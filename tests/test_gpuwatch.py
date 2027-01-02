"""Unit tests for gpuwatch. Standard library only:  python3 -m unittest discover -s tests -v"""
import argparse
import base64
import http.client
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import gpuwatch as gw  # noqa: E402


class Redaction(unittest.TestCase):
    def test_secrets_are_hidden(self):
        cases = {
            "vllm serve --api-key sk-zzz --port 8000": "sk-zzz",
            "llama-server --api-key=sk-zzz": "sk-zzz",
            "env OPENAI_API_KEY=sk-abc123 python serve.py": "sk-abc123",
            "WANDB_API_KEY=abc123 python t.py": "abc123",
            "AWS_SECRET_ACCESS_KEY=abc123 ./run": "abc123",
            "MY_SECRET_KEY=abc123 ./run": "abc123",
            "STRIPE_KEY=abc123 ./run": "abc123",
            "HF_TOKEN=hf_abc python x.py": "hf_abc",
            "huggingface-cli login --token hf_abc": "hf_abc",
            "tool --hf-token hf_abc": "hf_abc",
            "curl -H 'Authorization: Bearer abc.def' http://x": "abc.def",
            "mysql --password hunter2 -u root": "hunter2",
            "app --db-password='two words'": "two words",
            "ffmpeg -i rtsp://admin:hunter2@10.0.0.5:554/live": "hunter2",
            "python app.py --db postgres://u:hunter2@h/db": "hunter2",
            "curl -H Authorization: Basic dXNlcjpodW50ZXIy http://x": "dXNlcjpodW50ZXIy",
            "curl -H Authorization: rawtoken123 http://x": "rawtoken123",
            "curl -u admin:hunter2 http://x": "hunter2",
            "curl --user=admin:hunter2 http://x": "hunter2",
            "sshpass --pass hunter2 ssh box": "hunter2",
            "sshpass -p hunter2 ssh box": "hunter2",
            "gpg --passphrase hunter2 -d f": "hunter2",
        }
        for cmd, secret in cases.items():
            out = gw.redact(cmd)
            self.assertNotIn(secret, out, cmd)
            self.assertIn("***", out, cmd)

    def test_ordinary_flags_are_left_alone(self):
        for cmd in ("vllm serve --max-tokens 4096 --port 8000",
                    "llama-server --api-key-file /run/key -m model.gguf",
                    "python -m x --tokenizer-mode auto --max-new-tokens=512",
                    "TOKENIZERS_PARALLELISM=false python t.py",
                    "mysql -u root -h db", "app --user llm --passes 3",
                    "/usr/bin/python3 -m vllm.entrypoints.openai.api_server --model org/name"):
            self.assertEqual(gw.redact(cmd), cmd)

    def test_empty(self):
        self.assertEqual(gw.redact(""), "")
        self.assertIsNone(gw.redact(None))


class NvidiaParsing(unittest.TestCase):
    def test_gpu_row(self):
        r = gw.parse_gpu_row("0, NVIDIA CMP 170HX, GPU-1, 37, 1024, 8192, 55, 120.5, 250.0, [N/A], 1140, 1728, 2, 16")
        self.assertEqual((r["index"], r["name"], r["uuid"], r["util"]), (0, "NVIDIA CMP 170HX", "GPU-1", 37.0))
        self.assertEqual(r["mem_used"], 1024 * gw.MiB)
        self.assertIsNone(r["fan"])
        self.assertEqual(r["bus"], "PCIe GEN 2@16x")

    def test_gpu_row_rejects_junk(self):
        for line in ("", "garbage", "x, a, b, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11", "0, too, short"):
            self.assertIsNone(gw.parse_gpu_row(line))

    def test_unified_memory_rows(self):
        row = "0, NVIDIA GB10, GPU-1, 42, %s, %s, 51, 38.20, [N/A], [N/A], 2400, [N/A], 1, 1"
        for a, b, want in (("[N/A]", "[N/A]", True), ("[Not Supported]", "[Not Supported]", True),
                           ("[Unknown Error]", "[Unknown Error]", False), ("0", "[N/A]", False), ("1024", "8192", False)):
            self.assertIs(gw.parse_gpu_row(row % (a, b))["unified"], want, (a, b))

    def test_dmon_new_columns(self):
        p = gw.DmonParser()
        self.assertIsNone(p.feed("# gpu     sm    mem    enc    dec    jpg    ofa  rxpci  txpci"))
        self.assertIsNone(p.feed("# Idx      %      %      %      %      %      %   MB/s   MB/s"))
        self.assertEqual(p.feed("    0      5      1     12     31      0      0    410     77"),
                         (0, {"enc": 12.0, "dec": 31.0, "pcie_rx": 410.0, "pcie_tx": 77.0}))
        self.assertEqual(p.feed("    1      0      0      -      -      -      -      3      1"),
                         (1, {"enc": None, "dec": None, "pcie_rx": 3.0, "pcie_tx": 1.0}))

    def test_dmon_old_columns(self):
        p = gw.DmonParser()
        p.feed("# gpu    sm   mem   enc   dec rxpci txpci")
        self.assertEqual(p.feed("    0     9     2     4     7   100   200"),
                         (0, {"enc": 4.0, "dec": 7.0, "pcie_rx": 100.0, "pcie_tx": 200.0}))

    def test_dmon_needs_a_header_and_full_rows(self):
        p = gw.DmonParser()
        self.assertIsNone(p.feed("    0     9     2     4     7   100   200"))
        p.feed("# gpu    sm   mem   enc   dec rxpci txpci")
        self.assertIsNone(p.feed("    0     9"))
        self.assertIsNone(p.feed("Failed to initialize NVML"))


@unittest.skipUnless(sys.platform.startswith("linux"), "the NVIDIA collector is Linux-only")
class NvidiaCollector(unittest.TestCase):
    def setUp(self):
        self.bin = tempfile.mkdtemp()
        shutil.copy(os.path.join(HERE, "fake-nvidia-smi"), os.path.join(self.bin, "nvidia-smi"))
        self.env = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"]})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.bin, ignore_errors=True)

    def _collect(self, nv, want):
        deadline = time.time() + 15
        while time.time() < deadline:
            snap = nv.collect()
            if want(snap):
                return snap
            time.sleep(0.2)
        self.fail("collector never produced the expected snapshot: %r" % (snap,))

    def test_loop_mode(self):
        nv = gw.Nvidia(0.3)
        try:
            snap = self._collect(nv, lambda s: len(s["gpus"]) == 2 and s["gpus"][0].get("enc") is not None)
            g0, g1 = snap["gpus"]
            self.assertEqual((g0["util"], g0["enc"], g0["dec"], g0["pcie_rx"], g0["pcie_tx"]), (37.0, 12.0, 31.0, 410.0, 77.0))
            self.assertIsNone(g1["util"])
            self.assertIsNone(g1["enc"])
            self.assertEqual(g1["pcie_rx"], 3.0)
            self.assertNotIn("uuid", g0)
            self.assertEqual([(p["pid"], p["dev"], p["gpu_mem"]) for p in snap["procs"]], [(1, 1, 4096 * gw.MiB)])
            self.assertTrue(nv.gstream.ok and nv.dstream.ok)
        finally:
            nv.close()

    def test_unified_memory_machine(self):
        with mock.patch.dict(os.environ, {"FAKE_SMI_SPARK": "1"}):
            nv = gw.Nvidia(0.3)
            try:
                snap = self._collect(nv, lambda s: s["gpus"])
            finally:
                nv.close()
        g, host = snap["gpus"][0], snap["host"]
        self.assertEqual((g["name"], g["bus"], g["util"], g["power_limit"]), ("NVIDIA GB10", "Unified memory", 42.0, None))
        self.assertGreater(g["mem_total"], 0)
        self.assertEqual((g["mem_used"], g["mem_total"], g["unified_total"]), (host["mem_used"], host["mem_total"], host["mem_total"]))
        self.assertNotIn("unified", g)
        self.assertEqual([(p["dev"], p["gpu_mem"]) for p in snap["procs"]], [(0, 90000 * gw.MiB)])
        self.assertEqual(gw.summary_one("spark", snap, None)["mem_total_gb"], round(host["mem_total"] / gw.GiB, 1))

    def test_ordinary_gpus_have_no_unified_memory(self):
        nv = gw.Nvidia(0.3)
        try:
            snap = self._collect(nv, lambda s: len(s["gpus"]) == 2)
        finally:
            nv.close()
        self.assertEqual([("unified_total" in g, g["mem_total"]) for g in snap["gpus"]], [(False, 24576 * gw.MiB)] * 2)

    def test_falls_back_when_looping_is_unsupported(self):
        with mock.patch.dict(os.environ, {"FAKE_SMI_NOLOOP": "1"}):
            nv = gw.Nvidia(0.3)
            try:
                snap = nv.collect()                 # works straight away, before the fallback is decided
                self.assertEqual(len(snap["gpus"]), 2)
                snap = self._collect(nv, lambda s: not nv.dstream.ok and not nv.gstream.ok and s["gpus"] and s["gpus"][0].get("enc") == 12.0)
                self.assertEqual(snap["gpus"][0]["pcie_rx"], 410.0)
                self.assertEqual(len(snap["gpus"]), 2)     # still collected, one nvidia-smi run per sample
            finally:
                nv.close()


class LineStreams(unittest.TestCase):
    def test_lines_arrive(self):
        got = []
        ls = gw.LineStream(["sh", "-c", "while :; do echo tick; sleep 0.1; done"], got.append)
        try:
            time.sleep(1)
            self.assertTrue(got and got[0].strip() == "tick")
            self.assertTrue(ls.fresh(1))
        finally:
            ls.close()

    def test_a_command_that_cannot_run_is_given_up_on(self):
        dead = threading.Event()
        ls = gw.LineStream(["/nonexistent/gpuwatch-test"], lambda l: None, on_dead=dead.set)
        self.assertTrue(dead.wait(5))
        self.assertFalse(ls.ok)


class Prometheus(unittest.TestCase):
    TEXT = ('vllm:num_requests_running{model="a"} 2\nvllm:num_requests_running{model="b"} 3\n'
            'vllm:num_requests_running_total 99\n'
            'x_bucket{le="0.1"} 5\nx_bucket{le="0.5"} 10\nx_bucket{le="+Inf"} 10\n')

    def test_sum_and_avg_match_whole_names_only(self):
        self.assertEqual(gw.prom_sum(self.TEXT, "vllm:num_requests_running"), 5.0)
        self.assertEqual(gw.prom_avg(self.TEXT, "vllm:num_requests_running"), 2.5)
        self.assertIsNone(gw.prom_sum(self.TEXT, "missing"))

    def test_histogram_quantiles(self):
        b = gw.prom_hist(self.TEXT, "x")
        self.assertEqual(b, {0.1: 5.0, 0.5: 10.0, float("inf"): 10.0})
        self.assertAlmostEqual(gw.hist_quantile(b, 0.5), 0.1)
        self.assertAlmostEqual(gw.hist_quantile(b, 0.95), 0.46)
        self.assertIsNone(gw.hist_quantile({}, 0.5))
        self.assertIsNone(gw.hist_quantile({1.0: 0.0}, 0.5))

    def test_output_survives_junk_from_a_machine(self):
        junk = {"hostname": 'evil"\nname', "ts": "x", "gpus": [{"index": "0", "util": "99", "power": float("nan")}, "nope", None],
                "procs": [{"pid": [], "gpu_mem": True}, 7], "host": "nope", "services": [{"models": "x", "tps": "fast"}, []],
                "energy_wh": {}}
        text = gw.prometheus([("10.0.0.1", junk, None), ("10.0.0.2", None, "offline")]).decode()
        self.assertIn('gpuwatch_up{target="10.0.0.1",host="evil\\" name"} 1.0', text)
        self.assertIn('gpuwatch_up{target="10.0.0.2",host="10.0.0.2"} 0.0', text)
        self.assertNotIn("nan", text.lower())
        for line in text.splitlines():
            self.assertTrue(line.startswith("#") or line.startswith("gpuwatch_"), line)
        gw.summary_all([("10.0.0.1", junk, None)])

    def test_metrics_for_a_real_snapshot(self):
        snap = gw.Demo("nas").collect()
        snap.update(hostname="nas", services=gw.demo_services("nas"), ts=time.time(), energy_wh=1500.0)
        text = gw.prometheus([("10.0.0.10", snap, None)]).decode()
        for name in ("gpu_encoder_utilization_percent", "gpu_decoder_utilization_percent", "gpu_pcie_rx_megabytes_per_second",
                     "gpu_clock_graphics_mhz", "gpu_power_limit_watts", "process_gpu_memory_bytes", "service_camera_fps",
                     "energy_watt_hours_total", "build_info", "sample_age_seconds"):
            self.assertIn("\ngpuwatch_%s{" % name, text)
        self.assertIn("# TYPE gpuwatch_energy_watt_hours_total counter", text)
        one = gw.summary_one("10.0.0.10", snap, None)
        self.assertEqual((one["status"], one["energy_kwh"], one["gpus"]), ("online", 1.5, 1))

    def test_efficiency(self):
        snap = gw.Demo("nvidia1").collect()
        snap.update(hostname="n", services=[{"kind": "vllm", "tps": 30.0}], ts=time.time())
        snap["gpus"][0]["power"] = 150.0
        self.assertEqual(gw.summary_one("t", snap, None)["tps_per_watt"], 0.2)
        self.assertIsNone(gw._efficiency(0, 100))
        self.assertIsNone(gw._efficiency(10, None))


class Targets(unittest.TestCase):
    def test_valid(self):
        for t, want in (("192.168.1.50", ("gpuwatch", "192.168.1.50", "22")),
                        ("llm@box.lan:2222", ("llm", "box.lan", "2222")),
                        ("ssh://root@10.0.0.1/", ("root", "10.0.0.1", "22")),
                        ("[fe80::1]:2200", ("gpuwatch", "fe80::1", "2200"))):
            n = gw.norm_target(t)
            self.assertTrue(n, t)
            self.assertEqual(gw.parse_target(n, "gpuwatch"), want)

    def test_option_like_and_odd_input_is_refused(self):
        for t in ("-oProxyCommand=id", "host -oProxyCommand=id", "a b", "user name@host", "host:99999", "host:0",
                  "-user@host", "host;id", "$(id)", "`id`", "a" * 200, "", "user@", "[::1", "ho|st"):
            self.assertEqual(gw.norm_target(t), "", t)

    def test_pinned_services_stay_on_the_machine(self):
        for ok in ("http://localhost:8000", "http://127.0.0.1:8080/v1", "https://[::1]:9000"):
            self.assertTrue(gw.LOCAL_URL_RE.match(ok), ok)
        for bad in ("http://10.0.0.5:8000", "http://localhost.evil.com", "http://localhost@evil.com", "file:///etc/passwd",
                    "http://127.0.0.1:8000/?x=1", "http://127.0.0.1.evil.com:80"):
            self.assertFalse(gw.LOCAL_URL_RE.match(bad), bad)

    def test_a_redirect_is_not_followed(self):
        """A pinned service's API key must not travel to wherever a redirect points."""
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append((self.server.server_address[1], self.path, self.headers.get("Authorization")))
                if self.path == "/go":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:%d/stolen" % other.server_address[1])
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
        first, other = http.server.HTTPServer(("127.0.0.1", 0), H), http.server.HTTPServer(("127.0.0.1", 0), H)
        for srv in (first, other):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, _ = gw.http_get("http://127.0.0.1:%d/go" % first.server_address[1], key="sk-pinned", timeout=5)
            self.assertEqual(st, 302)
            self.assertEqual(seen, [(first.server_address[1], "/go", "Bearer sk-pinned")])
        finally:
            for srv in (first, other):
                srv.shutdown()
                srv.server_close()

    def test_ssh_errors_are_explained(self):
        self.assertIn("not authorized", gw.friendly_ssh_error(["user@h: Permission denied (publickey)."], False))
        self.assertIn("Trust new host key", gw.friendly_ssh_error(["Host key verification failed."], False))
        self.assertEqual(gw.friendly_ssh_error([], True), "connection closed")


class CpuStats(unittest.TestCase):
    STAT1 = "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0\ncpu1 50 0 50 400 0 0 0 0\nintr 1 2 3\n"
    STAT2 = "cpu  200 0 200 1000 0 0 0 0 0 0\ncpu0 150 0 100 450 0 0 0 0\ncpu1 50 0 100 550 0 0 0 0\nintr 1 2 3\n"
    CPUINFO = ("processor\t: 0\nmodel name\t: AMD Ryzen 9  7950X 16-Core Processor\nphysical id\t: 0\ncore id\t: 0\ncpu MHz\t\t: 3000.000\n\n"
               "processor\t: 1\nmodel name\t: AMD Ryzen 9  7950X 16-Core Processor\nphysical id\t: 0\ncore id\t: 0\ncpu MHz\t\t: 5000.000\n\n")

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.proc, self.sys = os.path.join(self.dir, "proc"), os.path.join(self.dir, "sys")
        self.put("proc/stat", self.STAT1)
        self.put("proc/cpuinfo", self.CPUINFO)
        self.put("proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\n")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def put(self, rel, text):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def test_usage_per_core(self):
        a, b = gw.parse_proc_stat(self.STAT1), gw.parse_proc_stat(self.STAT2)
        self.assertEqual(sorted(a), ["cpu", "cpu0", "cpu1"])
        self.assertEqual(gw.busy_pct(a["cpu"], b["cpu"]), 50.0)
        self.assertEqual(gw.busy_pct(a["cpu0"], b["cpu0"]), 75.0)
        self.assertEqual(gw.busy_pct(a["cpu1"], b["cpu1"]), 25.0)
        self.assertIsNone(gw.busy_pct(None, b["cpu"]))
        self.assertIsNone(gw.busy_pct(b["cpu"], b["cpu"]))
        self.assertEqual(gw.parse_proc_stat("cpu x y\ncpu0 1 2\njunk"), {})

    def test_cpuinfo(self):
        self.assertEqual(gw.parse_cpuinfo(self.CPUINFO), ("AMD Ryzen 9 7950X 16-Core Processor", 1))
        self.assertEqual(gw.parse_cpuinfo("Hardware\t: BCM2835\nModel\t: Raspberry Pi 4 Model B\n"), ("BCM2835", None))
        self.assertEqual(gw.parse_cpuinfo(""), (None, None))

    def test_cpuinfo_arm(self):
        core = "processor\t: %d\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU part\t: %s\n\n"
        spark = "".join(core % (i, "0xd85" if i % 10 >= 5 else "0xd87") for i in range(20))
        self.assertEqual(gw.parse_cpuinfo(spark), ("10x Cortex-X925 + 10x Cortex-A725", None))
        self.assertEqual(gw.parse_cpuinfo(spark + core % (20, "0xfff")), (None, None))

    def test_spark_temperature_and_clock(self):
        for i, (name, v) in enumerate((("TSOC", 90000), ("TS0E", 50000), ("TS0P", 61000), ("TS1E", 51000), ("TS1P", 63500), ("TGPU", 88000))):
            z = "sys/class/thermal/thermal_zone%d/" % i
            self.put(z + "type", "acpitz\n")
            self.put(z + "device/path", "\\_SB_.%s\n" % name)
            self.put(z + "temp", "%d\n" % v)
        self.put("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "2808000\n")
        self.put("sys/devices/system/cpu/cpu5/cpufreq/cpuinfo_max_freq", "3900000\n")
        h = gw.LinuxHost(self.proc, self.sys)
        self.assertEqual((h.temp(), h.max_clock), (63.5, 3900))

    def test_temperature_sensors(self):
        self.assertEqual(gw.find_cpu_temp_files(self.sys), [])
        self.put("sys/class/hwmon/hwmon0/name", "nvme\n")
        self.put("sys/class/hwmon/hwmon0/temp1_input", "70000\n")
        self.put("sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
        self.put("sys/class/thermal/thermal_zone0/temp", "51000\n")
        zone = os.path.join(self.sys, "class/thermal/thermal_zone0/temp")
        self.assertEqual(gw.find_cpu_temp_files(self.sys), [zone])        # no CPU hwmon: the thermal zone
        self.put("sys/class/hwmon/hwmon1/name", "k10temp\n")
        for i, (label, v) in enumerate((("Tctl", 64000), ("Tccd1", 60000)), 1):
            self.put("sys/class/hwmon/hwmon1/temp%d_label" % i, label + "\n")
            self.put("sys/class/hwmon/hwmon1/temp%d_input" % i, "%d\n" % v)
        self.assertEqual(gw.find_cpu_temp_files(self.sys), [os.path.join(self.sys, "class/hwmon/hwmon1/temp1_input")])

    def test_sample(self):
        self.put("sys/class/hwmon/hwmon2/name", "coretemp\n")
        self.put("sys/class/hwmon/hwmon2/temp1_label", "Package id 0\n")
        self.put("sys/class/hwmon/hwmon2/temp1_input", "48500\n")
        self.put("sys/class/hwmon/hwmon2/temp2_label", "Core 0\n")
        self.put("sys/class/hwmon/hwmon2/temp2_input", "99000\n")
        for c, khz in (("cpu0", 3000000), ("cpu1", 4000000)):
            self.put("sys/devices/system/cpu/%s/cpufreq/scaling_cur_freq" % c, "%d\n" % khz)
        self.put("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "5700000\n")
        h = gw.LinuxHost(self.proc, self.sys)
        host, cpu = h.sample()
        self.assertEqual((host["cpu"], cpu["per_core"], host["mem_used"], host["mem_total"]), (None, [], 750 * 1024, 1000 * 1024))
        self.put("proc/stat", self.STAT2)
        host, cpu = h.sample()
        self.assertEqual(host["cpu"], 50.0)
        self.assertEqual({k: cpu[k] for k in ("util", "per_core", "threads", "cores", "clock", "clock_max", "temp")},
                         {"util": 50.0, "per_core": [75.0, 25.0], "threads": 2, "cores": 1, "clock": 3500,
                          "clock_max": 5700, "temp": 48.5})
        self.assertTrue(cpu["model"].startswith("AMD Ryzen"))

    def psi(self, some10, some60, full10):
        self.put("proc/pressure/memory", "some avg10=%s avg60=%s avg300=0.00 total=1\nfull avg10=%s avg60=0.00 avg300=0.00 total=1\n" % (some10, some60, full10))

    def ram(self, available, total=247, key="MemAvailable"):
        self.put("proc/meminfo", "MemTotal: %d kB\n%s: %d kB\nSwapTotal: 41943040 kB\nSwapFree: 0 kB\n" % (total << 20, key, available * (1 << 20)))

    def test_memory_level(self):
        h = gw.LinuxHost(self.proc, self.sys)
        for what, available, psi, want in (
                ("waiting, but 145 GB available", 145, (80, 40, 65), "warning"),
                ("waiting and nearly out", 13, (80, 40, 65), "critical"),
                ("nearly out, the minute's average still low", 13, (80, 3, 65), "critical"),
                ("calm, but next to nothing left", 5, (0, 0, 0), "critical"),
                ("calm with little left", 13, (0, 0, 0), "normal"),
                ("a burst of a few seconds", 145, (80, 6, 65), "normal"),
                ("the minute after a stall", 145, (2, 30, 0.4), "normal"),
                ("a lasting slowdown", 145, (25, 25, 4), "warning")):
            self.ram(available)
            self.psi(*psi)
            got = h.pressure()
            self.assertEqual((got["mem_pressure"], got["mem_available"], got["mem_stall"]), (want, available * gw.GiB, psi[0]), what)

    def test_memory_level_with_parts_missing(self):
        h = gw.LinuxHost(self.proc, self.sys)
        for available, want in ((145, "normal"), (5, "critical")):          # no PSI: RAM alone decides
            self.ram(available)
            self.assertEqual((h.pressure()["mem_pressure"], h.pressure()["mem_stall"]), (want, None))
        self.psi(80, 40, 65)
        self.ram(145, key="MemFree")                                         # no MemAvailable: worked out from what is free
        self.assertEqual((h.pressure()["mem_available"], h.mem()), (145 * gw.GiB, (102 * gw.GiB, 247 * gw.GiB)))
        self.put("proc/meminfo", "MemTotal: 1000 kB\n")                      # nothing about free RAM: never critical
        self.assertEqual((h.pressure()["mem_pressure"], h.pressure()["mem_available"], h.mem()), ("warning", None, (None, 1000 * 1024)))
        self.put("proc/pressure/memory", "some avg10=80.00 total=1\n")       # no minute's average
        self.assertEqual(h.pressure()["mem_pressure"], "warning")
        for rel in ("proc/meminfo", "proc/pressure/memory"):
            self.put(rel, "junk\n")
        self.assertEqual(h.pressure(), gw.NO_PRESSURE)
        os.remove(os.path.join(self.proc, "meminfo"))
        self.assertEqual((h.pressure(), h.mem()), (gw.NO_PRESSURE, (None, None)))

    def test_zfs_cache_counts_as_available(self):
        self.ram(5)
        h = gw.LinuxHost(self.proc, self.sys)
        self.assertEqual(h.pressure()["mem_pressure"], "critical")
        self.put("proc/spl/kstat/zfs/arcstats", "13 1 0x01 147 39984 1 2\nname type data\nhits 4 9\nc_min 4 %d\nc_max 4 1\nsize 4 %d\ncompressed_size 4 7\n"
                 % (8 * gw.GiB, 108 * gw.GiB))
        self.assertEqual((h.pressure()["mem_pressure"], h.pressure()["mem_available"]), ("normal", 105 * gw.GiB))
        self.assertEqual(h.mem()[0], 242 * gw.GiB)                           # the RAM figure on the card stays as it was

    def test_swap_traffic(self):
        h = gw.LinuxHost(self.proc, self.sys)
        h.page = 16384
        vm = lambda i, o: self.put("proc/vmstat", "nr_free_pages 5\npswpin %d\npswpout %d\npswpin_zero 9\n" % (i, o))
        self.assertEqual(h.swap_traffic(0), (None, None))                    # no vmstat
        vm(1000, 2000)
        self.assertEqual(h.swap_traffic(10), (None, None))                   # the first poll has nothing to compare with
        vm(1000 + 625, 2000 + 62500)
        self.assertEqual(h.swap_traffic(12), (5.1, 512.0))                   # pages of 16 KB over 2 seconds
        self.assertEqual(h.swap_traffic(14), (0.0, 0.0))
        self.assertEqual(h.swap_traffic(14), (None, None))                   # no time has passed
        vm(3, 4)
        self.assertEqual(h.swap_traffic(16), (None, None))                   # counters started again
        vm(3, 4 + 125)
        self.assertEqual(h.swap_traffic(17), (0.0, 2.0))
        os.remove(os.path.join(self.proc, "vmstat"))
        self.assertEqual((h.swap_traffic(18), h.prev_swap), ((None, None), None))

    def test_memory_from_older_collectors(self):
        def level(kind="nvidia", used=102, total=247, pressure="critical", **more):
            snap = {"kind": kind, "host": dict({"mem_used": used, "mem_total": total, "mem_pressure": pressure}, **more)}
            gw.memory_from_older(snap)
            return snap["host"]["mem_pressure"], snap["host"].get("mem_available")
        self.assertEqual(level(), ("warning", 145))
        self.assertEqual(level(used=234), ("critical", 13))
        self.assertEqual(level(used=247), ("critical", None))                # it had no MemAvailable to go by
        self.assertEqual(level(pressure="normal"), ("normal", 145))
        self.assertEqual(level(kind="apple"), ("critical", None))            # a Mac's level is the system's own
        self.assertEqual(level(mem_available=None), ("critical", None))      # a current collector has decided for itself
        for junk in ({}, {"host": "x"}, {"host": {"mem_used": "1", "mem_total": []}}):
            gw.memory_from_older(junk)

    def test_memory_pressure(self):
        h = gw.LinuxHost(self.proc, self.sys)
        self.assertEqual(h.pressure(), dict(gw.NO_PRESSURE, mem_available=250 * 1024, mem_pressure="normal"))     # an old kernel: no swap, PSI or vmstat
        self.put("proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapCached: 5 kB\nSwapTotal: 400 kB\nSwapFree: 100 kB\n")
        for some, full, want in (("0.00", "0.00", "normal"), ("12.50", "3.00", "warning"), ("40.00", "22.00", "warning")):
            self.psi(some, some, full)
            host, _ = h.sample()
            self.assertEqual((host["swap_used"], host["swap_total"], host["mem_pressure"], host["mem_stall"]),
                             (300 * 1024, 400 * 1024, want, float(some)))
        mac = "vm.swapusage: total = 2048.00M  used = 1024.50M  free = 1023.50M  (encrypted)\nkern.memorystatus_vm_pressure_level: %d\n"
        got = gw.parse_mac_memory(mac % 4)
        self.assertEqual((got["swap_used"], got["swap_total"], got["mem_pressure"]), (int(1024.5 * gw.MiB), 2048 * gw.MiB, "critical"))
        self.assertEqual(gw.parse_mac_memory(mac.replace(".", ",").replace("vm,", "vm.") % 1)["swap_total"], 2048 * gw.MiB)
        self.assertEqual(gw.parse_mac_memory(""), gw.NO_PRESSURE)
        self.assertEqual([gw.parse_mac_memory(mac % n)["mem_pressure"] for n in (1, 2, 4, 9)], ["normal", "warning", "critical", None])

        snap = gw.Demo("nas").collect()
        snap.update(hostname="nas", ts=time.time())
        snap["host"].update(got)
        text = gw.prometheus([("10.0.0.10", snap, None)]).decode()
        self.assertIn('gpuwatch_host_memory_pressure_level{target="10.0.0.10",host="nas"} 2', text)
        self.assertIn("gpuwatch_host_swap_used_bytes{", text)
        one = gw.summary_one("10.0.0.10", snap, None)
        self.assertEqual((one["swap_used_gb"], one["mem_pressure"]), (1.0, "critical"))
        self.assertEqual((one["ram_available_gb"], one["swap_in_mb_per_s"]), (None, None))
        snap["host"].update(mem_available=13 * gw.GiB, mem_stall=65.04, swap_in=12.0, swap_out=300.5)
        one = gw.summary_one("10.0.0.10", snap, None)
        self.assertEqual([one[k] for k in ("ram_available_gb", "mem_stall_percent", "swap_in_mb_per_s", "swap_out_mb_per_s")], [13.0, 65.0, 12.0, 300.5])
        text = gw.prometheus([("10.0.0.10", snap, None)]).decode()
        for line in ("host_memory_available_bytes", "host_swap_in_megabytes_per_second", "host_swap_out_megabytes_per_second"):
            self.assertIn("gpuwatch_%s{" % line, text)
        snap["host"].update(mem_pressure=["junk"], swap_used="junk")
        one = gw.summary_one("10.0.0.10", snap, None)
        self.assertEqual((one["swap_used_gb"], one["mem_pressure"]), (None, None))
        self.assertNotIn("host_memory_pressure_level", gw.prometheus([("10.0.0.10", snap, None)]).decode())

    def test_clock_falls_back_to_cpuinfo(self):
        self.assertEqual(gw.LinuxHost(self.proc, self.sys).clock(), 4000)

    def test_history_and_exports(self):
        hist = {}
        gw.record_hist(hist, [{"index": 0, "util": 5}], 100.0)
        gw.record_cpu(hist, {"util": 40.0, "temp": 55.0}, 100.0)
        gw.record_cpu(hist, "junk", 101.0)
        with mock.patch("time.time", return_value=101.0):
            j = gw.hist_json(hist)
        self.assertEqual((list(j["gpus"]), j["cpu"]), (["0"], [[1.0, 40.0, 55.0]]))

        h = gw.LongHist()
        base = 1_000_000 * gw.LONG_STEP
        with mock.patch("time.time", return_value=base + 200):
            h.add(base, [], None, {"util": 10.0, "temp": 50.0})
            h.add(base + 1, [], None, {"util": 30.0, "temp": 60.0})
            h.add(base + gw.LONG_STEP, [], None, None)
            d = h.dump()
            self.assertEqual(d["cpu"], [[base + gw.LONG_STEP, 20.0, 60.0]])
            self.assertEqual(gw.LongHist(d).dump()["cpu"], d["cpu"])

        snap = gw.Demo("nas").collect()
        snap.update(hostname="nas", ts=time.time())
        text = gw.prometheus([("10.0.0.10", snap, None)]).decode()
        for name in ("host_cpu_temperature_celsius", "host_cpu_clock_mhz", "host_load1", "host_load15", "host_cpu_threads"):
            self.assertIn("\ngpuwatch_%s{" % name, text)
        self.assertIn('gpuwatch_host_cpu_core_utilization_percent{core="15",target="10.0.0.10",host="nas"}', text)
        one = gw.summary_one("10.0.0.10", snap, None)
        self.assertEqual(one["cpu_temp_c"], round(snap["cpu"]["temp"]))
        self.assertEqual(one["load_1m"], snap["cpu"]["load"][0])
        apple = gw.Demo("apple").collect()
        apple.update(hostname="mac", ts=time.time())
        one = gw.summary_one("10.0.0.40", apple, None)
        self.assertEqual(one["cpu_temp_c"], round(apple["cpu"]["temp"]))
        self.assertEqual(one["temp_max_c"], round(apple["gpus"][0]["temp"]))
        self.assertIsNone(one["cpu_clock_mhz"])
        old = dict(apple, cpu=None)          # a collector from before CPU details
        self.assertIsNone(gw.summary_one("10.0.0.40", old, None)["load_1m"])
        self.assertNotIn("host_load1", gw.prometheus([("10.0.0.40", old, None)]).decode())


class FakeSMC:
    """Answers like AppleSMC: a table of (key, type, value bytes)."""
    def __init__(self, table):
        self.table = table

    def __call__(self, msg):
        assert len(msg) == 80
        out = bytearray(80)
        key, index = struct.unpack_from("<I", msg, 0)[0], struct.unpack_from("<I", msg, 44)[0]
        rows = {int.from_bytes(k, "big"): (t, v) for k, t, v in self.table}
        if msg[42] == 8:
            struct.pack_into("<I", out, 0, int.from_bytes(self.table[index][0], "big"))
        elif key == int.from_bytes(b"#KEY", "big"):
            out[48:52] = len(self.table).to_bytes(4, "big")
        elif key not in rows:
            out[40] = 0x84                      # no such key
        elif msg[42] == 9:
            struct.pack_into("<II", out, 28, len(rows[key][1]), int.from_bytes(rows[key][0], "big"))
        elif msg[42] == 5:
            assert struct.unpack_from("<I", msg, 28)[0] == len(rows[key][1])
            out[48:48 + len(rows[key][1])] = rows[key][1]
        return bytes(out)


class MacTemperatures(unittest.TestCase):
    F = staticmethod(lambda v: struct.pack("<f", v))

    def test_average_per_part(self):
        F = self.F
        smc = gw.MacTemps(FakeSMC([(b"Tg05", b"flt ", F(50)), (b"Tg0D", b"flt ", F(60)), (b"Tg0L", b"flt ", F(0)),
                                   (b"Tp01", b"flt ", F(40.5)), (b"Te05", b"flt ", F(41.5)),
                                   (b"Tp0X", b"ui8 ", b"\x07"), (b"TB0T", b"flt ", F(25)), (b"FNum", b"ui8 ", b"\x02")]))
        self.assertEqual({k: len(v) for k, v in smc.keys.items()}, {"gpu": 3, "cpu": 2})
        self.assertEqual(smc.read(), {"gpu": 55.0, "cpu": 41.0})

    def test_no_sensors(self):
        self.assertEqual(gw.MacTemps(FakeSMC([(b"FNum", b"ui8 ", b"\x02")])).read(), {"gpu": None, "cpu": None})
        self.assertEqual(gw.MacTemps(lambda msg: None).read(), {"gpu": None, "cpu": None})


class History(unittest.TestCase):
    def test_minute_averages(self):
        h = gw.LongHist()
        base = 1_000_000 * gw.LONG_STEP
        with mock.patch("time.time", return_value=base + 200):
            for i, (u, p, t) in enumerate(((10, 100, 40), (30, 200, 50))):
                h.add(base + i, [{"index": 0, "util": u, "mem_used": 1, "mem_total": 4, "power": p, "temp": t},
                                 {"index": 1, "util": None, "power": 50}], 20.0 + i)
            self.assertEqual(h.dump(), {"gpus": {}, "node": [], "cpu": []})   # the minute isn't over yet
            h.add(base + gw.LONG_STEP, [{"index": 0, "util": 90}], None)
            d = h.dump()
        end = base + gw.LONG_STEP
        self.assertEqual(d["gpus"]["0"], [[end, 20.0, 25.0, 150.0, 50]])
        self.assertEqual(d["gpus"]["1"], [[end, None, None, 50.0, None]])
        self.assertEqual(d["node"], [[end, 200.0, 20.5]])

    def test_round_trip_trim_and_junk(self):
        now = time.time()
        saved = {"gpus": {"0": [[now - 90000, 1, 1, 1, 1], [now - 60, 50.0, 60.0, 70.0, 40.0], "junk", [1, 2]],
                          "evil": [[now, 1, 1, 1, 1]], "1": "nope"},
                 "node": [[now - 60, 70.0, None], None, ["x", 1, 2]]}
        h = gw.LongHist(saved)
        self.assertEqual(h.dump(), {"gpus": {"0": [[now - 60, 50.0, 60.0, 70.0, 40.0]]}, "node": [[now - 60, 70.0, None]], "cpu": []})
        j = h.to_json()
        self.assertEqual(j["step"], gw.LONG_STEP)
        self.assertAlmostEqual(j["gpus"]["0"][0][0], 60, delta=2)
        for junk in (None, [], "x", {"gpus": [], "node": {}}):
            self.assertEqual(gw.LongHist(junk).dump(), {"gpus": {}, "node": [], "cpu": []})

    def test_short_history_ignores_junk(self):
        hist = {}
        gw.record_hist(hist, [{"index": 0, "util": 5, "mem_used": 1, "mem_total": 2}, {"index": "x"}, {"index": True},
                              {"index": 999}, {}], 100.0)
        self.assertEqual(list(hist), [0])
        self.assertEqual(list(hist[0]), [(100.0, 5.0, 50.0)])


class AuthStore(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"GPUWATCH_PASSWORD": "correct horse", "GPUWATCH_API_TOKEN": ""})
        self.env.start()
        self.sleep = mock.patch("time.sleep")        # failed logins are slowed down; not in tests
        self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        self.env.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_sessions_survive_a_restart_and_are_stored_hashed(self):
        a = gw.Auth(self.dir)
        self.assertIsNone(a.login("wrong"))
        tok = a.login("correct horse")
        self.assertTrue(a.valid(tok))
        with open(os.path.join(self.dir, "sessions.json")) as f:
            raw = f.read()
        self.assertNotIn(tok, raw)
        self.assertEqual(os.stat(os.path.join(self.dir, "sessions.json")).st_mode & 0o777, 0o600)
        b = gw.Auth(self.dir)
        self.assertTrue(b.valid(tok))
        self.assertFalse(b.valid(tok + "x"))
        self.assertFalse(b.valid(""))
        b.logout(tok)
        self.assertFalse(gw.Auth(self.dir).valid(tok))

    def test_expired_sessions_are_dropped(self):
        a = gw.Auth(self.dir)
        tok = a.login("correct horse")
        a.sessions[a._sid(tok)] = time.time() - 1
        a._save_sessions()
        self.assertFalse(gw.Auth(self.dir).valid(tok))

    def test_changing_the_password_signs_everyone_out(self):
        tok = gw.Auth(self.dir).login("correct horse")
        with mock.patch.dict(os.environ, {"GPUWATCH_PASSWORD": "a new passphrase"}):
            b = gw.Auth(self.dir)
            self.assertFalse(b.valid(tok))
            self.assertIsNone(b.login("correct horse"))
            self.assertTrue(b.login("a new passphrase"))

    def test_old_hashes_are_upgraded(self):
        old = gw.Auth._hash("correct horse", it=1000)
        with open(os.path.join(self.dir, "auth.json"), "w") as f:
            json.dump({"pw": old, "api_token": "tok"}, f)
        a = gw.Auth(self.dir)                         # password known from the environment: upgraded at start
        self.assertEqual(a._iters(a.pw), gw.PBKDF2_ITERS)
        self.assertEqual(a.api_token, "tok")
        with open(os.path.join(self.dir, "auth.json"), "w") as f:
            json.dump({"pw": old, "api_token": "tok"}, f)
        with mock.patch.dict(os.environ, {"GPUWATCH_PASSWORD": ""}):
            b = gw.Auth(self.dir)                     # no password in the environment: upgraded at the next sign-in
            self.assertEqual(b._iters(b.pw), 1000)
            self.assertTrue(b.login("correct horse"))
            self.assertEqual(b._iters(b.pw), gw.PBKDF2_ITERS)
            self.assertTrue(gw.Auth(self.dir).login("correct horse"))

    def test_the_example_password_is_never_accepted(self):
        with mock.patch.dict(os.environ, {"GPUWATCH_PASSWORD": gw.EXAMPLE_PASSWORDS[0]}), mock.patch("builtins.print") as out:
            a = gw.Auth(self.dir)
            self.assertIsNone(a.login(gw.EXAMPLE_PASSWORDS[0]))
            generated = [c.args[0].split()[-1] for c in out.call_args_list if "generated login password" in c.args[0]]
            self.assertTrue(a.login(generated[0]))
        # also when an earlier version had already stored it
        with open(os.path.join(self.dir, "auth.json"), "w") as f:
            json.dump({"pw": gw.Auth._hash(gw.EXAMPLE_PASSWORDS[0]), "api_token": "tok"}, f)
        with mock.patch.dict(os.environ, {"GPUWATCH_PASSWORD": gw.EXAMPLE_PASSWORDS[0]}), mock.patch("builtins.print"):
            self.assertIsNone(gw.Auth(self.dir).login(gw.EXAMPLE_PASSWORDS[0]))

    def test_sign_in_tries_are_limited(self):
        t = gw.Throttle(3, 2.0, keep=2)
        self.assertEqual([t.take("a", now=100.0) for _ in range(4)], [0, 0, 0, 2])
        self.assertEqual(t.take("b", now=100.0), 0)              # another client has its own count
        self.assertGreater(t.take("c", now=100.0), 0)            # the table is full of clients still being counted
        self.assertEqual(t.take("a", now=101.0), 1)
        self.assertEqual(t.take("a", now=102.0), 0)              # one more every 2 seconds
        self.assertEqual(t.take("c", now=500.0), 0)              # idle clients are forgotten
        self.assertLessEqual(len(t.buckets), 2)
        a = gw.Auth(self.dir)
        self.assertEqual([bool(a.throttled("10.0.0.9")) for _ in range(6)], [False] * 5 + [True])
        self.assertFalse(a.throttled("10.0.0.10"))
        for i in range(20):                                      # many addresses share the limit for everyone
            a.throttled("10.1.0.%d" % i)
        self.assertTrue(a.throttled("10.2.0.1"))

    def test_the_visitor_behind_a_trusted_proxy(self):
        nets = gw.parse_nets("192.168.1.5, 172.16.0.0/12 nonsense")
        self.assertEqual(len(nets), 2)
        ip = gw.client_ip
        self.assertEqual(ip("192.168.1.5", "10.0.0.7", nets), "10.0.0.7")
        self.assertEqual(ip("172.20.0.1", "6.6.6.6, 10.0.0.7, 192.168.1.5", nets), "10.0.0.7")     # the last one that is no proxy
        self.assertEqual(ip("10.0.0.9", "1.2.3.4", nets), "10.0.0.9")            # not a proxy: its header is not believed
        self.assertEqual(ip("10.0.0.9", "1.2.3.4", []), "10.0.0.9")
        self.assertEqual(ip("192.168.1.5", None, nets), "192.168.1.5")
        self.assertEqual(ip("192.168.1.5", "10.0.0.7, garbage", nets), "192.168.1.5")
        self.assertEqual(ip("192.168.1.5", "192.168.1.5", nets), "192.168.1.5")

    def test_authenticator_code(self):
        self.assertEqual(gw.totp(b"12345678901234567890", 59 // 30), "287082")         # RFC 6238 test vector
        secret = "JBSW Y3DP-EHPK 3PXP jbswy3dp"
        tok = gw.Auth(self.dir).login("correct horse")
        with mock.patch.dict(os.environ, {"GPUWATCH_TOTP_SECRET": secret}):
            a = gw.Auth(self.dir)
            self.assertFalse(a.valid(tok))                         # turning it on signs everyone out
            now = time.time()
            good = gw.totp(a.totp_secret, int(now // 30))
            for bad in ("", "abcdef", "12345", str((int(good) + 1) % 1000000).zfill(6)):
                self.assertIsNone(a.login("correct horse", bad), bad)
            self.assertIsNone(a.login("wrong", good))
            self.assertTrue(a.login("correct horse", good[:3] + " " + good[3:]))
            self.assertIsNone(a.login("correct horse", good))      # a code works once
            self.assertTrue(a.code_ok(gw.totp(a.totp_secret, int(now // 30) + 1), now))      # a clock a step off
            self.assertFalse(a.code_ok(gw.totp(a.totp_secret, int(now // 30) + 3), now))
            self.assertTrue(gw.Auth(self.dir).totp_secret)         # same secret: nobody is signed out again
        for bad in ("not base32!", "ABCD"):
            with mock.patch.dict(os.environ, {"GPUWATCH_TOTP_SECRET": bad}):
                self.assertRaises(SystemExit, gw.Auth, self.dir)   # asked for and unusable: don't start without it

    def test_programs_without_arguments(self):
        for cmd, want in (("/usr/bin/python3 -m vllm.entrypoints.openai.api_server --api-key sk-x", "python3 -m vllm.entrypoints.openai.api_server"),
                          ("/opt/venv/bin/python /srv/app/serve.py --weird-secret-flag hunter2", "python serve.py"),
                          ("/usr/lib/ffmpeg/bin/ffmpeg -i rtsp://admin:pw@10.0.0.5/live", "ffmpeg"),
                          ("VLLM::EngineCore", "VLLM::EngineCore"), ("", ""), (None, "")):
            self.assertEqual(gw.program_only(cmd), want)

    def test_session_lifetime_can_be_set(self):
        self.assertEqual(gw.Auth(self.dir).session_days, 30)
        for raw, want in (("7", 7), ("0.5", 0.5), ("0", 1 / 24.0), ("9999", 365), ("soon", 30)):
            with mock.patch.dict(os.environ, {"GPUWATCH_SESSION_DAYS": raw}):
                a = gw.Auth(self.dir)
                self.assertAlmostEqual(a.session_days, want)
        with mock.patch.dict(os.environ, {"GPUWATCH_SESSION_DAYS": "2"}):
            a = gw.Auth(self.dir)
            tok = a.login("correct horse")
            left = a.sessions[a._sid(tok)] - time.time()
            self.assertTrue(2 * 86400 - 5 < left <= 2 * 86400)

    def test_api_token(self):
        a = gw.Auth(self.dir)
        self.assertTrue(a.token_ok("Bearer " + a.api_token))
        for bad in ("", "Bearer", "Bearer x", a.api_token, "Basic " + a.api_token):
            self.assertFalse(a.token_ok(bad))


class FakeInvoke:
    """A stand-in InvokeAI: version and queue endpoints, can be stopped and started on the same port."""

    def __init__(self, version):
        self.version, self.hits, self.srv = version, [], None
        self.port = None
        self.start()

    def start(self):
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.hits.append(self.path)
                body = {"/api/v1/app/version": {"version": outer.version},
                        "/api/v1/queue/default/status": {"queue": {"in_progress": 0, "pending": 0}, "processor": {}}}.get(self.path)
                data = json.dumps(body if body is not None else {"detail": "Not Found"}).encode()
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        http.server.ThreadingHTTPServer.allow_reuse_address = True
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", self.port or 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class ServiceIdentity(unittest.TestCase):
    def services(self, found):
        s = gw.Services.__new__(gw.Services)          # no background thread: the test drives each pass
        s.pins, s.lock, s.found, s.fails = [], threading.Lock(), found, {}
        s.counters, s.ttft_hist, s.down, s.refreshed, s.last_full = {}, {}, {}, {}, time.time()
        s.prefill, s.pending, s.ports = {}, {}, {f["port"] for f in found}
        for f in found:
            s.refreshed[f["_base"]] = time.time()
        return s

    def test_an_updated_service_shows_its_new_version_once_it_is_back(self):
        inv = FakeInvoke("6.14.2")
        base = "http://127.0.0.1:%d" % inv.port
        s = self.services([{"kind": "invokeai", "name": "InvokeAI", "port": inv.port, "version": "6.14.2", "_base": base}])
        try:
            s._poll(); s._refresh()
            self.assertEqual(s.snapshot()[0]["version"], "6.14.2")
            self.assertNotIn("/api/v1/app/version", inv.hits)          # nothing to re-read while it just keeps running
            inv.stop()                                                   # the update: stopped, upgraded, started again
            s._poll(); s._refresh()
            self.assertIn(base, s.down)
            self.assertEqual(s.snapshot()[0]["version"], "6.14.2")
            inv.version = "6.14.4"
            inv.start()
            time.sleep(1.6)
            s._poll(); s._refresh()
            self.assertEqual(s.snapshot()[0]["version"], "6.14.4")
            self.assertNotIn(base, s.down)
            n = inv.hits.count("/api/v1/app/version")
            s._poll(); s._refresh()
            self.assertEqual(inv.hits.count("/api/v1/app/version"), n)  # read once, not on every pass
            self.assertFalse([h for h in inv.hits if h not in ("/api/v1/app/version", "/api/v1/queue/default/status")])
        finally:
            inv.stop()

    def test_identity_is_also_re_read_now_and_then(self):
        inv = FakeInvoke("7.0.0")
        base = "http://127.0.0.1:%d" % inv.port
        s = self.services([{"kind": "invokeai", "name": "InvokeAI", "port": inv.port, "version": "6.14.4", "_base": base}])
        try:
            s.refreshed[base] = time.time() - gw.REFRESH_SECONDS - 1
            s._refresh()
            self.assertEqual(s.snapshot()[0]["version"], "7.0.0")
        finally:
            inv.stop()

    TF_METRICS = """# TYPE tensorfold:requests_running gauge
tensorfold:requests_running 1
tensorfold:requests_waiting 2
tensorfold:generation_tokens_running %d
tensorfold:prompt_tokens_total 677
tensorfold:prompt_tokens_cached_total 9999
tensorfold:generation_tokens_total 4856
tensorfold:kv_cache_usage_ratio{pool="0"} 0.25
tensorfold:time_to_first_token_seconds_bucket{le="0.5"} 7
tensorfold:time_to_first_token_seconds_bucket{le="+Inf"} 12
"""

    def test_tensorfold(self):
        pages = {"/v1/models": '{"data": [{"id": "DeepSeek-V4.1-Flash-1214", "owned_by": "tensorfold"}]}',
                 "/api/ps": '{"models": [{"name": "DeepSeek-V4.1-Flash-1214"}]}',
                 "/health": '{"status": "ok", "live": {"decode_tokens_per_second": 59.54, "prefill_tokens_per_second": 0.0}}',
                 "/metrics": self.TF_METRICS % 100}

        def get(url, want_headers=False, **kw):
            body = pages.get(url[len("http://h:8888"):])
            r = (404, "") if body is None else (200, body)
            return r + ({},) if want_headers else r
        with mock.patch.object(gw, "http_get", side_effect=get):
            r = gw.identify("http://h:8888")
            self.assertEqual((r["kind"], r["models"]), ("tensorfold", ["DeepSeek-V4.1-Flash-1214"]))
            s = self.services([dict(r, name="TensorFold", port=8888, _base="http://h:8888")])
            s._poll()
            got = s.snapshot()[0]
            self.assertEqual([got[k] for k in ("running", "queued", "tps", "prefill_tps", "kv_cache")], [1, 2, 59.5, 0.0, 0.25])
            # a version without live speeds: from the token counters, including tokens of unfinished requests
            pages["/health"] = '{"status": "ok"}'
            pages["/metrics"] = self.TF_METRICS % 200
            s.counters = {k: (v, t - 2.0) for k, (v, t) in s.counters.items()}
            s._poll()
            got = s.snapshot()[0]
            self.assertTrue(45 < got["tps"] <= 50, got["tps"])
            self.assertEqual(got["prefill_tps"], 0.0)

    def test_a_service_that_was_dropped_is_found_again_without_a_full_scan(self):
        inv = FakeInvoke("7.0.0")
        base = "http://127.0.0.1:%d" % inv.port
        s = self.services([{"kind": "invokeai", "name": "InvokeAI", "port": inv.port, "version": "7.0.0", "_base": base}])
        with mock.patch.object(gw, "KNOWN_PORTS", []), \
                mock.patch.object(gw, "listening_ports", side_effect=lambda: {p: ("127.0.0.1", "") for p in ([9999, inv.port] if up else [9999])}):
            up = True
            s.ports.add(9999)
            s._check_alive(); s._check_new()
            self.assertEqual((inv.hits, s.pending), ([], {}))              # nothing new: nothing is probed
            inv.stop()
            up = False
            for _ in range(gw.DROP_AFTER):
                s._check_alive(); s._check_new()
            self.assertEqual(s.snapshot(), [])
            inv.version = "7.1.0"
            inv.start()
            up = True
            try:
                s._check_alive(); s._check_new()
                got = s.snapshot()
                self.assertEqual([(f["name"], f["version"], f["port"]) for f in got], [("InvokeAI", "7.1.0", inv.port)])
                self.assertEqual((s.diag()["services"], s.pending), (1, {}))
            finally:
                inv.stop()

    def test_a_new_port_is_retried_while_its_model_loads_and_then_given_up_on(self):
        s, calls, answer = self.services([]), [], {"kind": "loading"}
        s.pins = [{"name": "Big model", "url": "http://localhost:8123", "key": "k"}]

        def ident(base, key=None, loose=False):
            calls.append((base, key))
            return dict(answer) if answer else None
        clock = [1000.0]
        with mock.patch.object(gw, "KNOWN_PORTS", []), mock.patch.object(gw, "identify", side_effect=ident), \
                mock.patch.object(gw, "listening_ports", return_value={8123: ("127.0.0.1", ""), 22: ("127.0.0.1", ""), 50000: ("127.0.0.1", "")}), \
                mock.patch("time.time", side_effect=lambda: clock[0]):
            s._check_new(); s._check_new()
            self.assertEqual(calls, [("http://localhost:8123", "k")])      # once, with the pin's key; not SSH or a high port
            clock[0] += gw.RETRY_SECONDS[0]
            answer = {"kind": "vllm", "models": ["m"]}
            s._check_new()
            self.assertEqual([(f["name"], f["pinned"]) for f in s.snapshot()], [("Big model", True)])
            self.assertNotIn("_key", s.snapshot()[0])
            s2, answer = self.services([]), None
            calls.clear()
            for _ in range(200):
                s2._check_new()
                clock[0] += gw.CHECK_SECONDS
            self.assertEqual((len(calls), s2.pending), (1 + len(gw.RETRY_SECONDS), {}))

    def test_a_server_that_is_still_loading_is_not_called_unknown(self):
        with mock.patch.object(gw, "http_get", side_effect=lambda url, want_headers=False, **kw: (503, "") + (({},) if want_headers else ())):
            self.assertEqual(gw.identify("http://h:1"), {"kind": "loading"})
        s = gw.Services.__new__(gw.Services)
        s.pins, s.lock, s.found, s.down, s.fails, s.refreshed = [], threading.Lock(), [], {}, {}, {}
        with mock.patch.object(gw, "KNOWN_PORTS", []), mock.patch.object(gw, "identify", return_value={"kind": "loading"}), \
                mock.patch.object(gw, "listening_ports", return_value={8000: ("127.0.0.1", "")}):
            s._discover()
        self.assertEqual((s.snapshot(), list(s.pending)), ([], [8000]))

    MLX_METRICS = """# TYPE vllm:num_requests_running gauge
vllm:num_requests_running 1
vllm:num_requests_waiting 2
vllm:prompt_tokens_total 99999
vllm:generation_tokens_total 500
mlx_serve:generation_tokens_decoded_total %d
mlx_serve:requests_prefilling %d
mlx_serve:prefill_tokens_live %d
vllm:time_to_first_token_seconds_bucket{le="0.5"} 7
vllm:time_to_first_token_seconds_bucket{le="+Inf"} 12
"""

    def test_mlx_serve(self):
        pages = {"/v1/models": (200, '{"data": [{"id": "DeepSeek-V4.1-Flash", "owned_by": "mlx-serve"}]}'),
                 "/props": (200, '{"default_generation_settings": {}}'), "/api/ps": (200, '{"models": []}'),
                 "/metrics": (503, "metrics not enabled (start with --metrics)")}

        def get(url, want_headers=False, **kw):
            r = pages.get(url[len("http://h:8001"):], (404, ""))
            return r + ({},) if want_headers else r
        with mock.patch.object(gw, "http_get", side_effect=get):
            r = gw.identify("http://h:8001")
            self.assertEqual((r["kind"], gw.service_label(r)), ("mlxserve", "mlx-serve"))
            s = self.services([dict(r, name="mlx-serve", port=8001, _base="http://h:8001")])
            s._poll()
            got = s.snapshot()[0]
            self.assertEqual((got["no_metrics"], got["running"], got["tps"]), (True, None, None))
            clock = [1000.0]
            with mock.patch("time.time", side_effect=lambda: clock[0]):
                def poll(*vals):
                    pages["/metrics"] = (200, self.MLX_METRICS % vals)
                    clock[0] += 2
                    s._poll()
                    return s.snapshot()[0]
                got = poll(1000, 1, 0)
                self.assertEqual((got["no_metrics"], got["running"], got["queued"], got["prefill_tps"]), (False, 1, 2, 0.0))
                self.assertEqual(poll(1000, 1, 8192)["prefill_tps"], 4096.0)
                self.assertEqual(poll(1000, 1, 8192)["prefill_tps"], 2048.0)      # between two chunks: averaged, not zero
                got = poll(1080, 0, 0)
                self.assertEqual((got["tps"], got["prefill_tps"]), (40.0, 0.0))

    # the field names other monitoring tools read from these two; wallet and pool sign-in as a miner might show them
    SRB = {"rig_name": "r", "miner_version": "4.0.0", "mining_time": 3600, "total_cpu_workers": 0,
           "gpu_devices": [{"device": "gpu0", "bus_id": 1, "asic_power": 118}, {"device": "gpu1", "bus_id": 2, "asic_power": 122}],
           "algorithms": [{"name": "pearlhash", "hashrate": {"now": 9, "1min": 9, "1hr": 121e6, "gpu": {"gpu0": 61e6, "gpu1": 62e6, "total": 123e6}, "cpu": {"total": 0}},
                           "shares": {"accepted": 512, "rejected": 3}, "pool": {"latency": 38, "wallet": "SECRETWALLET"}}]}
    OZM = {"version": "1.8.7", "wallet": "SECRETWALLET", "devices": [{"power": 100.5}, {"power": 99.5}],
           "algos": [{"name": "qhash", "total_hashrate": 5e8, "pool_hashrate": 4.9e8, "total_accepted_shares": 40, "total_rejected_shares": 1}]}

    def test_miners(self):
        # answers the same page for every path, the hardest case for telling it from InvokeAI ("version") and ComfyUI ("devices")
        for page, kind, power in ((self.SRB, "srbminer", 240.0), (self.OZM, "onezerominer", 200.0)):
            answer = [(200, json.dumps(page))]
            with mock.patch.object(gw, "http_get", side_effect=lambda url, want_headers=False, **kw: answer[0] + (({},) if want_headers else ())):
                r = gw.identify("http://h:1")
                self.assertEqual((r["kind"], r["version"], r["miner_power"]), (kind, page.get("miner_version") or page["version"], power))
                self.assertNotIn("SECRETWALLET", json.dumps(r))
                s = self.services([dict(r, name=gw.service_label(r), port=1, _base="http://h:1")])
                s._poll()
                a = s.snapshot()[0]["algos"][0]
                self.assertEqual((a["hashrate"], a["accepted"], a["rejected"]), (123e6, 512, 3) if kind == "srbminer" else (5e8, 40, 1))
                answer[0] = (None, "")
                s._poll()
                self.assertEqual(s.snapshot()[0]["algos"], [])                # not its last hashrate for ever
        self.assertEqual(gw.parse_miner(self.SRB)["algos"][0]["gpus"], [[0, 61e6], [1, 62e6]])

    def test_a_miner_page_with_anything_missing_or_odd(self):
        for j in (None, [], {}, {"algorithms": []}, {"algorithms": [{"name": "x"}]}, {"algos": [{"name": "x"}]}, {"algos": 3}, {"version": "6.9.0"}):
            self.assertIsNone(gw.parse_miner(j))
        r = gw.parse_miner({"algorithms": [{"hashrate": {"gpu": None, "now": "12.5"}, "shares": 4}, 7], "gpu_devices": {"a": 1}})
        self.assertEqual((r["algos"][0]["hashrate"], r["algos"][0]["accepted"], r["miner_power"]), (12.5, None, None))
        r = gw.parse_miner({"algos": [{"total_hashrate": float("nan"), "total_accepted_shares": -1}], "devices": [{"power": True}]})
        self.assertEqual((r["algos"][0]["hashrate"], r["algos"][0]["accepted"], r["miner_power"]), (None, None, None))

    def test_miner_ports_are_tried_and_other_high_ports_are_not(self):
        with mock.patch.object(gw, "KNOWN_PORTS", []), mock.patch.object(gw, "MINER_PORTS", [63002]), \
                mock.patch.object(gw, "listening_ports", return_value={63002: ("127.0.0.1", ""), 63003: ("127.0.0.1", "")}):
            self.assertEqual(list(gw.Services._open_ports()), [63002])

    def test_miners_in_metrics_and_summary(self):
        snaps = [("a", {"hostname": "a", "gpus": [], "services": [dict(gw.parse_miner(self.SRB), name="SRBMiner", port=21550)]}, None),
                 ("b", {"hostname": "b", "gpus": [], "services": [dict(gw.parse_miner(self.OZM), name="OneZeroMiner", port=3001)]}, None),
                 ("c", {"hostname": "c", "gpus": [], "services": [dict(gw.parse_miner(self.SRB), name="SRBMiner", port=21550)]}, None)]
        got = gw.summary_all(snaps)["mining"]
        self.assertEqual(got, {"pearlhash": {"hashrate": 246e6, "accepted": 1024, "rejected": 6}, "qhash": {"hashrate": 5e8, "accepted": 40, "rejected": 1}})
        text = gw.prometheus(snaps).decode()
        self.assertRegex(text, r'gpuwatch_miner_hashrate\{[^}]*algorithm="pearlhash"[^}]*\} 123000000')
        self.assertIn("# TYPE gpuwatch_miner_shares_rejected_total counter", text)

    def test_labels(self):
        label = lambda **f: gw.service_label(dict({"kind": "openai", "models": []}, **f))
        self.assertEqual(label(models=["mlx-community/Kokoro-82M-bf16", "mlx-community/parakeet-tdt-0.6b-v2"]), "Speech (mlx-audio)")
        self.assertEqual(label(models=["/models/UI-TARS-1.5-7B-8bit", "mlx-community/whisper-large-v3-turbo"]), "MLX server")
        self.assertEqual(label(models=["whisper-1"]), "Speech API")
        self.assertEqual(label(models=["x"], owner="omlx"), "oMLX")
        self.assertEqual(label(), "OpenAI API")
        self.assertEqual(label(kind="vllm"), "vLLM")

    def test_what_each_kind_re_reads(self):
        pages = {"/identity": '<MediaContainer size="0" machineIdentifier="x" version="1.43.0.1234-abc"></MediaContainer>',
                 "/System/Info/Public": '{"ProductName": "Jellyfin Server", "Version": "10.12.0"}',
                 "/api/version": "0.17.1-abc\n", "/v1/models": '{"data": [{"id": "new-model"}, {"id": "second"}, "junk"]}'}
        with mock.patch.object(gw, "http_get", side_effect=lambda url, **kw: (200, pages["/" + url.split("//", 1)[1].split("/", 1)[1]])):
            self.assertEqual(gw.refresh_identity("plex", "http://h:1"), {"version": "1.43.0.1234"})
            self.assertEqual(gw.refresh_identity("jellyfin", "http://h:1"), {"version": "10.12.0"})
            self.assertEqual(gw.refresh_identity("frigate", "http://h:1"), {"version": "0.17.1-abc"})
            for kind in ("vllm", "tensorfold", "llamacpp", "openai", "ollama"):
                self.assertEqual(gw.refresh_identity(kind, "http://h:1"), {"models": ["new-model", "second"], "auth": False})
        with mock.patch.object(gw, "http_get", return_value=(None, "")) as g:
            for kind in ("invokeai", "plex", "jellyfin", "frigate", "vllm", "openai"):
                self.assertEqual(gw.refresh_identity(kind, "http://h:1"), {})
            self.assertEqual(gw.refresh_identity("comfyui", "http://h:1"), {})
            self.assertEqual(gw.refresh_identity("custom", "http://h:1"), {})
            self.assertEqual(g.call_count, 6)                            # comfyui and custom make no request
        with mock.patch.object(gw, "http_get", return_value=(401, '{"error": "unauthorized"}')):
            self.assertEqual(gw.refresh_identity("openai", "http://h:1"), {})   # a locked server keeps its "API key needed" state


class FakeBroker:
    """Just enough of an MQTT 3.1.1 broker to record what a client publishes."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.connect, self.published, self.pings = None, [], 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _packet(self, c):
        head = c.recv(1)
        if not head:
            return None
        n, shift = 0, 0
        while True:
            b = c.recv(1)[0]
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        body = b""
        while len(body) < n:
            body += c.recv(n - len(body))
        return head[0], body

    def _serve(self):
        c, _ = self.srv.accept()
        try:
            while True:
                pkt = self._packet(c)
                if not pkt:
                    return
                kind, body = pkt
                if kind == 0x10:
                    self.connect = body
                    c.sendall(b"\x20\x02\x00\x00")
                elif kind & 0xF0 == 0x30:
                    tl = struct.unpack("!H", body[:2])[0]
                    self.published.append((body[2:2 + tl].decode(), body[2 + tl:], bool(kind & 1)))
                elif kind == 0xC0:
                    self.pings += 1
                    c.sendall(b"\xd0\x00")
        except (OSError, IndexError):
            pass

    def topics(self):
        return {t: (p, r) for t, p, r in list(self.published)}


class MqttPublisher(unittest.TestCase):
    def test_packets(self):
        self.assertEqual(gw._mqtt_len(0), b"\x00")
        self.assertEqual(gw._mqtt_len(127), b"\x7f")
        self.assertEqual(gw._mqtt_len(128), b"\x80\x01")
        self.assertEqual(gw._mqtt_len(16384), b"\x80\x80\x01")
        self.assertEqual(gw.mqtt_publish_packet("a/b", "hi", retain=True), b"\x31\x07\x00\x03a/bhi")
        pkt = gw.mqtt_connect_packet("cid", "user", "pw", "w/t", "offline", keepalive=60)
        self.assertEqual(pkt[:2], bytes([0x10, len(pkt) - 2]))
        self.assertEqual(pkt[2:9], b"\x00\x04MQTT\x04")
        self.assertEqual(pkt[9], 0x02 | 0x04 | 0x20 | 0x80 | 0x40)
        self.assertEqual(pkt[10:12], b"\x00\x3c")
        self.assertEqual(pkt[12:], b"\x00\x03cid\x00\x03w/t\x00\x07offline\x00\x04user\x00\x02pw")
        self.assertEqual(gw.mqtt_connect_packet("cid")[9], 0x02)

    def test_publishes_state_and_home_assistant_discovery(self):
        broker = FakeBroker()
        snap = gw.Demo("nvidia1").collect()
        snap.update(hostname="vllm-node", services=gw.demo_services("nvidia1"), ts=time.time(), energy_wh=2500.0)

        class Hub:
            machines = [("llm@192.168.10.204:2222", snap, None), ("192.168.10.9", None, "offline")]

            def snapshots(self):
                return list(self.machines)

        hub = Hub()
        env = {"GPUWATCH_MQTT_HOST": "127.0.0.1", "GPUWATCH_MQTT_PORT": str(broker.port), "GPUWATCH_MQTT_USER": "ha",
               "GPUWATCH_MQTT_PASSWORD": "secret", "GPUWATCH_MQTT_INTERVAL": "2", "GPUWATCH_MQTT_PREFIX": "",
               "GPUWATCH_MQTT_DISCOVERY": "homeassistant", "GPUWATCH_MQTT_TLS": ""}
        with mock.patch.dict(os.environ, env):
            m = gw.Mqtt.from_env(hub)
        deadline = time.time() + 5
        while time.time() < deadline and "gpuwatch/fleet" not in broker.topics():
            time.sleep(0.05)
        t = broker.topics()
        self.assertIn(b"\x00\x02ha\x00\x06secret", broker.connect)
        self.assertIn(b"gpuwatch/status\x00\x07offline", broker.connect)        # last will
        self.assertEqual(t["gpuwatch/status"], (b"online", True))
        mid = "llm_192_168_10_204_2222"
        self.assertEqual(t["gpuwatch/%s/availability" % mid], (b"online", True))
        self.assertEqual(t["gpuwatch/192_168_10_9/availability"], (b"offline", True))
        state = json.loads(t["gpuwatch/%s/state" % mid][0])
        self.assertEqual((state["name"], state["status"], state["energy_kwh"]), ("vllm-node", "online", 2.5))
        self.assertFalse(t["gpuwatch/%s/state" % mid][1])
        for key, *_ in gw.HA_SENSORS:
            self.assertIn(key, state)                                            # every sensor has a value to read
        cfg, retained = t["homeassistant/sensor/gpuwatch_%s/power_w/config" % mid]
        cfg = json.loads(cfg)
        self.assertTrue(retained)
        self.assertEqual(cfg["unique_id"], "gpuwatch_%s_power_w" % mid)
        self.assertEqual(cfg["state_topic"], "gpuwatch/%s/state" % mid)
        self.assertEqual((cfg["device_class"], cfg["unit_of_measurement"]), ("power", "W"))
        self.assertEqual(cfg["device"]["name"], "vllm-node")
        self.assertEqual(json.loads(t["homeassistant/sensor/gpuwatch_%s/energy_kwh/config" % mid][0])["state_class"], "total_increasing")
        self.assertIn("homeassistant/binary_sensor/gpuwatch_%s/online/config" % mid, t)
        self.assertNotIn("homeassistant/sensor/gpuwatch_192_168_10_9/power_w/config", t)   # never reported: nothing to announce
        self.assertEqual(json.loads(t["gpuwatch/fleet"][0])["machines"], 2)
        self.assertTrue(m.status()["connected"])
        # a removed machine has its entities taken away again
        hub.machines = hub.machines[1:]
        deadline = time.time() + 6
        while time.time() < deadline and broker.topics()["homeassistant/sensor/gpuwatch_%s/power_w/config" % mid][0] != b"":
            time.sleep(0.05)
        self.assertEqual(broker.topics()["homeassistant/sensor/gpuwatch_%s/power_w/config" % mid], (b"", True))
        self.assertGreaterEqual(broker.pings, 1)

    def test_off_unless_configured(self):
        with mock.patch.dict(os.environ, {"GPUWATCH_MQTT_HOST": ""}):
            self.assertIsNone(gw.Mqtt.from_env(object()))


class FakeNtfy:
    """Records what is published; answers with `status`."""

    def __init__(self):
        self.got, self.status, outer = [], 200, self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.got.append((self.path, self.headers.get("Authorization"), body))
                self.send_response(outer.status)
                if outer.status == 302:
                    self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d/lab-alerts" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class NtfyAlerts(unittest.TestCase):
    def alerts(self, url="https://ntfy.sh/lab-alerts", **env):
        keep = {"GPUWATCH_NTFY_TOKEN": "", "GPUWATCH_NTFY_CLICK": "", "GPUWATCH_ALERT_OFFLINE_SECONDS": "", "GPUWATCH_ALERT_GPU_TEMP": "", "GPUWATCH_ALERT_MAC_GPU_TEMP": "",
                "GPUWATCH_ALERT_GPU_LOST": "", "GPUWATCH_ALERT_FAN": "", "GPUWATCH_ALERT_MINER": "", "GPUWATCH_ALERT_REJECTED_PERCENT": ""}
        with mock.patch.dict(os.environ, dict(keep, **env)), mock.patch("sys.stderr"):
            return gw.Alerts(None, url, start=False)

    @staticmethod
    def snap(pressure="normal", temp=50, swap=0):
        return {"hostname": "rig", "host": {"mem_pressure": pressure, "swap_used": swap}, "gpus": [{"index": 0, "temp": 40}, {"index": 1, "temp": temp}]}

    def play(self, a, steps, t=1000):
        """steps: [(seconds, snapshot or None)]; one pass every 5 s. Returns [(second, title)]."""
        out, t0 = [], t
        for secs, snap in steps:
            for _ in range(secs // 5):
                out += [(t - t0, e[1]) for e in a.check([("10.0.0.1", snap, None if snap else "no response")], t)]
                t += 5
        return out

    def test_offline(self):
        a = self.alerts()
        self.assertEqual(self.play(a, [(60, self.snap()), (100, None), (60, self.snap())]), [])          # a reboot is not an alert
        self.assertEqual(self.play(self.alerts(), [(60, self.snap()), (600, None), (300, self.snap())]),
                         [(180, "rig is offline"), (690, "rig is back online")])
        self.assertEqual(self.play(self.alerts(), [(200, None)]), [(120, "10.0.0.1 is offline")])        # never seen: its address
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_OFFLINE_SECONDS="600"), [(500, None)]), [])

    def test_memory(self):
        ok, warn, crit = self.snap(), self.snap("warning"), self.snap("critical", swap=3 * gw.GiB)
        self.assertEqual(self.play(self.alerts(), [(60, ok), (100, warn), (60, ok), (5, crit), (60, ok)]), [])
        self.assertEqual(self.play(self.alerts(), [(60, ok), (300, warn), (120, ok)]),
                         [(180, "rig is short of memory"), (420, "rig has enough memory again")])
        # straight to critical: one alert, not two, and one all-clear
        self.assertEqual(self.play(self.alerts(), [(60, ok), (300, crit), (300, warn), (120, ok)]),
                         [(70, "rig is almost out of memory"), (720, "rig has enough memory again")])
        self.assertEqual([t for _, t in self.play(self.alerts(), [(300, warn), (60, crit), (120, ok)])],
                         ["rig is short of memory", "rig is almost out of memory", "rig has enough memory again"])
        # a machine that goes down short of memory still gets its all-clear afterwards
        self.assertEqual([t for _, t in self.play(self.alerts(), [(300, crit), (300, None), (300, ok)])],
                         ["rig is almost out of memory", "rig is offline", "rig is back online", "rig has enough memory again"])

    @staticmethod
    def linux(pressure, available, stall=65.0, **more):
        host = dict({"mem_pressure": pressure, "mem_available": available * gw.GiB, "mem_total": 247 * gw.GiB, "mem_stall": stall,
                     "swap_used": 40 * gw.GiB, "swap_in": 12.0, "swap_out": 300.0}, **more)
        return {"hostname": "thebeast", "host": host, "gpus": []}

    def test_memory_wording(self):
        def said(*steps):
            a, out = self.alerts(), []
            for t, snap in enumerate(s for secs, s in steps for _ in range(secs // 5)):
                out += [e[1:3] for e in a.check([("m", snap, None)], t * 5)]
            return out
        ok = self.linux("normal", 150, 0.0, swap_in=0.0, swap_out=0.0)
        slow, short, crit = self.linux("warning", 145), self.linux("warning", 20), self.linux("critical", 13)
        fine = "150 GB of 247 GB RAM available. Time spent waiting: 0% of the last 10 s. Swap: 40.0 GB in use, 0 MB/s in, 0 MB/s out."
        tail = " Time spent waiting: 65% of the last 10 s. Swap: 40.0 GB in use, 12 MB/s in, 300 MB/s out."
        self.assertEqual(said((60, ok), (100, slow), (60, ok)), [])          # a stall of under two minutes rings no phone
        self.assertEqual(said((60, ok), (300, slow), (120, ok)), [
            ("thebeast is slowed down by memory", "Programs are waiting on memory, 145 GB of 247 GB still available." + tail),
            ("thebeast is no longer slowed down by memory", fine)])
        self.assertEqual(said((60, ok), (300, short), (120, ok)), [
            ("thebeast is short of memory", "Programs are waiting on memory, 20.0 GB of 247 GB still available." + tail),
            ("thebeast has enough memory again", fine)])
        self.assertEqual(said((60, ok), (30, crit), (120, ok)), [
            ("thebeast is almost out of memory", "13.0 GB of 247 GB RAM available." + tail + " The system may stop programs."),
            ("thebeast has enough memory again", fine)])
        # from slow to nearly out: a second alert, and the all-clear is the serious one's
        self.assertEqual([t for t, _ in said((300, slow), (60, crit), (60, slow), (120, ok))],
                         ["thebeast is slowed down by memory", "thebeast is almost out of memory", "thebeast has enough memory again"])
        # parts missing: what is known is said, and nothing breaks
        bare = self.linux("warning", 145, None, swap_used=None, swap_in=None, swap_out=None)
        self.assertEqual(said((300, bare))[0][1], "Programs are waiting on memory, 145 GB of 247 GB still available.")
        # a Mac says what it always did
        self.assertEqual(said((60, self.snap("critical", swap=3 * gw.GiB))),
                         [("rig is almost out of memory", "Memory pressure is critical, 3.0 GB of swap in use. The system may stop programs.")])

    def test_temperature(self):
        steps = [(60, self.snap()), (90, self.snap(temp=88)), (120, self.snap(temp=83)), (90, self.snap(temp=70))]
        self.assertEqual(self.play(self.alerts(), steps), [(120, "rig: GPU at 88°C"), (330, "rig: GPU cooled down")])
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_GPU_TEMP="0"), steps), [])
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_GPU_TEMP="90"), steps), [])
        # a Mac has a limit of its own
        mac = lambda temp: dict(self.snap(temp=temp), kind="apple")
        self.assertEqual(self.play(self.alerts(), [(60, mac(60)), (300, mac(95))]), [])
        self.assertEqual(self.play(self.alerts(), [(60, mac(60)), (90, mac(103))]), [(120, "rig: GPU at 103°C")])
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_MAC_GPU_TEMP="0"), [(60, mac(60)), (90, mac(103))]), [])

    @staticmethod
    def rig(n=4, expected=4, fan=60, temp=65):
        g = [{"index": i, "temp": 60, "fan": 55} for i in range(n)]
        g[-1].update(temp=temp, fan=fan)
        return {"hostname": "rig", "host": {}, "gpus": g, "gpus_expected": expected}

    def test_a_gpu_that_dropped_out(self):
        full, short = self.rig(), self.rig(3)
        self.assertEqual(self.play(self.alerts(), [(60, full), (30, short), (60, full)]), [])           # a blip is not an alert
        got = self.play(self.alerts(), [(60, full), (300, short), (300, full)])
        self.assertEqual([t for _, t in got], ["rig lost a GPU", "rig has all its GPUs again"])
        self.assertLessEqual(got[0][0], 60 + 70)
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_GPU_LOST="0"), [(60, full), (300, short)]), [])
        self.assertEqual(self.play(self.alerts(), [(300, self.rig(3, expected=None))]), [])             # nothing known to compare with
        # after the hub takes three as this machine's normal, the alert clears
        self.assertEqual([t for _, t in self.play(self.alerts(), [(300, short), (300, self.rig(3, 3))])],
                         ["rig lost a GPU", "rig has all its GPUs again"])

    @staticmethod
    def miner(rate=1e6, acc=100, rej=0, algos=True):
        a = [{"name": "qhash", "hashrate": rate, "accepted": acc, "rejected": rej}] if algos else []
        return {"hostname": "rig", "host": {}, "gpus": [], "services": [{"kind": "onezerominer", "port": 3001, "algos": a}]}

    def test_a_miner_that_stopped(self):
        on, zero, none = self.miner(), self.miner(0), {"hostname": "rig", "host": {}, "gpus": [], "services": []}
        for dead in (zero, self.miner(algos=False), none):
            got = self.play(self.alerts(), [(60, on), (400, dead), (300, on)])
            self.assertEqual([t for _, t in got], ["rig stopped mining", "rig is mining again"])
            self.assertEqual(self.play(self.alerts(), [(60, on), (240, dead), (60, on)]), [])           # a restart is not an alert
        self.assertEqual(self.play(self.alerts(), [(900, none)]), [])                                   # never mined
        self.assertEqual(self.play(self.alerts(), [(900, zero)]), [])                                   # still building its first tables
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_MINER="0"), [(60, on), (900, zero)]), [])

    def test_rejected_shares(self):
        good = [(60, self.miner(acc=100 + 10 * i, rej=0)) for i in range(40)]
        bad = [(60, self.miner(acc=500, rej=5 * i)) for i in range(20)]
        self.assertEqual(self.play(self.alerts(), good), [])
        self.assertEqual([t for _, t in self.play(self.alerts(), good + bad)], ["rig: many rejected shares"])
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_REJECTED_PERCENT="0"), good + bad), [])
        self.assertEqual(self.play(self.alerts(), [(300, self.miner(acc=0, rej=900))]), [])             # from before the hub looked
        fixed = [(60, self.miner(acc=20 * i, rej=0)) for i in range(20)]                                # restarted: counters from zero
        self.assertEqual([t for _, t in self.play(self.alerts(), good + bad + fixed)], ["rig: many rejected shares", "rig: shares are accepted again"])

    def test_a_fan_that_stopped(self):
        ok, dead = self.rig(), self.rig(fan=0, temp=82)
        got = self.play(self.alerts(), [(60, ok), (300, dead), (300, ok)])
        self.assertEqual([t for _, t in got], ["rig: a GPU fan has stopped", "rig: GPU fans are turning again"])
        self.assertEqual(self.play(self.alerts(), [(60, ok), (300, self.rig(fan=0, temp=45))]), [])     # fans that rest while the card is cool
        self.assertEqual(self.play(self.alerts(), [(60, ok), (300, self.rig(fan=None, temp=82))]), [])  # no fan reading at all (Macs, liquid cooling)
        self.assertEqual(self.play(self.alerts(GPUWATCH_ALERT_FAN="0"), [(60, ok), (300, dead)]), [])

    def test_junk_and_removed_machines(self):
        a = self.alerts()
        for t in range(0, 300, 5):
            self.assertEqual(a.check([("m", {"host": "x", "gpus": [1, {"temp": "hot"}, {"temp": None}]}, None),
                                      ("n", {"host": {"mem_pressure": ["critical"]}, "gpus": None}, None)], t), [])
        a.check([], 400)
        self.assertEqual((a.state, a.names), ({}, {}))

    def test_what_happens_together_is_one_message(self):
        a = self.alerts()
        two = lambda t: a.check([("a", None, "timed out"), ("b", None, "timed out")], t)
        two(0)
        title, text, prio, tags = a.message(two(130))
        self.assertEqual((title, prio, tags), ("2 machine alerts", 4, ("red_circle",)))
        self.assertEqual(text, "a is offline: timed out\nb is offline: timed out")
        self.assertEqual(a.message([(False, "x is back online", "ok", "t")]), ("x is back online", "ok", 3, ("t",)))

    def test_sending(self):
        srv = FakeNtfy()
        try:
            a = self.alerts(srv.url, GPUWATCH_NTFY_TOKEN="tk_1", GPUWATCH_NTFY_CLICK="https://gpuwatch.lan/")
            self.assertIsNone(a.send("Türe: 88°C", "text", 4, ("fire",)))
            self.assertEqual(srv.got, [("/", "Bearer tk_1", {"topic": "lab-alerts", "title": "Türe: 88°C", "message": "text",
                                                             "priority": 4, "tags": ["fire"], "click": "https://gpuwatch.lan/"})])
            self.assertNotIn("lab-alerts", json.dumps(a.status()))
            srv.status = 302                                                # never follow: the token stays with this server
            self.assertIn("302", a.send("t", "m"))
            self.assertEqual(len(srv.got), 2)
            srv.status = 500
            a.queue.append(("later", "m", 3, ()))
            with mock.patch("sys.stderr"):
                a._flush(100.0)
                srv.status = 200
                a._flush(130.0)
            self.assertEqual((len(a.queue), len(srv.got)), (1, 3))          # kept, and not retried right away
            a._flush(161.0)
            self.assertEqual((len(a.queue), srv.got[-1][2]["title"], a.status()["error"]), (0, "later", None))
        finally:
            srv.close()
        self.assertTrue(a.send("t", "m"))                                   # server gone: an error, not an exception

    def test_settings(self):
        with mock.patch.dict(os.environ, {"GPUWATCH_NTFY_URL": ""}):
            self.assertIsNone(gw.Alerts.from_env(None))
        self.assertEqual(self.alerts("https://lab.lan/ntfy/topic/").server, "https://lab.lan/ntfy")
        for bad in ("ntfy.sh/topic", "https://ntfy.sh", "https://ntfy.sh/", "file:///etc/passwd", "https://u:p@ntfy.sh/t", "https://ntfy.sh/a b"):
            a = self.alerts(bad)
            self.assertIsNone(a.server, bad)
            self.assertIn("GPUWATCH_NTFY_URL", a.send("t", "m"))


@unittest.skipUnless(shutil.which("ssh-keygen"), "the hub needs ssh-keygen")
class HubHttp(unittest.TestCase):
    """The real hub over HTTP, with the simulated fleet."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.env = mock.patch.dict(os.environ, {"GPUWATCH_PASSWORD": "ci passphrase", "GPUWATCH_DEMO_FLEET": "1",
                                               "GPUWATCH_API_TOKEN": "apitoken", "GPUWATCH_MQTT_HOST": "", "GPUWATCH_HOSTS": "", "GPUWATCH_NTFY_URL": ""})
        cls.env.start()
        args = argparse.Namespace(interval=0.2, state_dir=cls.dir, ssh_user="", name="", hosts="")
        cls.hub = gw.Handler.hub = gw.Hub(args)
        cls.srv = gw.ThreadingHTTPServer(("127.0.0.1", 0), gw.Handler)
        cls.srv.daemon_threads = True
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.cookie = cls.login("ci passphrase")
        cls.hub.auth.per_client, cls.hub.auth.everyone = gw.Throttle(1000, 0.01), gw.Throttle(1000, 0.01)   # the limits have their own tests
        deadline = time.time() + 5
        while time.time() < deadline and any(s is None for _, s, _ in cls.hub.snapshots()):
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.env.stop()
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def req(cls, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict(r.getheaders()), data

    @classmethod
    def login(cls, pw):
        st, h, _ = cls.req("POST", "/login", "password=" + pw.replace(" ", "+"),
                           {"Content-Type": "application/x-www-form-urlencoded"})
        return (h.get("Set-Cookie") or "").split(";")[0] if st == 303 and h.get("Location") == "/" else None

    def get(self, path, **headers):
        st, _, data = self.req("GET", path, headers=dict({"Cookie": self.cookie}, **headers))
        return st, (json.loads(data) if data[:1] in (b"{", b"[") else data)

    def post(self, path, obj, **headers):
        h = {"Cookie": self.cookie, "X-Gpuwatch": "1", "Content-Type": "application/json"}
        h.update(headers)
        st, _, data = self.req("POST", path, json.dumps(obj), {k: v for k, v in h.items() if v is not None})
        return st, json.loads(data or b"{}")

    def test_everything_needs_a_sign_in(self):
        for path in ("/config", "/metrics", "/api/summary", "/proxy/10.0.0.30/stats", "/proxy/10.0.0.30/long"):
            self.assertEqual(self.req("GET", path)[0], 401, path)
        self.assertEqual(self.req("GET", "/")[0], 303)
        self.assertEqual(self.req("GET", "/healthz")[0], 200)
        self.assertIsNone(self.login("wrong"))

    def test_test_alert(self):
        self.assertEqual(self.post("/ntfy-test", {}), (200, {"ok": False, "error": "GPUWATCH_NTFY_URL is not set"}))
        self.assertEqual(self.post("/ntfy-test", {}, **{"X-Gpuwatch": None})[0], 403)
        self.assertEqual(self.post("/ntfy-test", {}, Cookie="gw_session=x")[0], 403)
        srv = FakeNtfy()
        try:
            with mock.patch.dict(os.environ, {"GPUWATCH_NTFY_URL": srv.url, "GPUWATCH_NTFY_TOKEN": ""}):
                self.hub.alerts = gw.Alerts(self.hub, srv.url, start=False)
            self.assertEqual(self.post("/ntfy-test", {}), (200, {"ok": True, "error": None}))
            self.assertEqual(srv.got[0][2]["title"], "gpuwatch test")
            self.assertEqual(self.get("/config")[1]["ntfy"]["error"], None)
        finally:
            self.hub.alerts = None
            srv.close()

    def test_the_agent_endpoints_are_gone(self):
        for path in ("/stats", "/history"):
            self.assertEqual(self.get(path)[0], 404)

    def test_security_headers(self):
        st, h, _ = self.req("GET", "/login")
        self.assertIn("script-src 'sha256-", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertNotIn("Access-Control-Allow-Origin", h)
        st, h, body = self.req("GET", "/", headers={"Cookie": self.cookie})
        self.assertEqual(st, 200)
        self.assertIn(b'id="ver"', body)                         # where the page shows the version from /config
        self.assertEqual(self.get("/config")[1]["version"], gw.VERSION)
        self.assertNotIn(gw.VERSION.encode(), self.req("GET", "/login")[2])    # not shown before signing in
        self.assertNotIn("'unsafe-inline'; style", h["Content-Security-Policy"].split("script-src")[1].split(";")[0])

    def test_tab_icon_is_served_without_signing_in(self):
        for path, ctype, magic in (("/favicon.svg", "image/svg+xml", b"<svg"), ("/favicon.ico", "image/x-icon", b"\0\0\1\0"),
                                   ("/apple-touch-icon.png", "image/png", b"\x89PNG")):
            st, h, body = self.req("GET", path)
            self.assertEqual((st, h["Content-Type"]), (200, ctype))
            self.assertTrue(body.startswith(magic))
            self.assertIn("max-age", h["Cache-Control"])
            for page in (self.req("GET", "/login")[2], self.req("GET", "/", headers={"Cookie": self.cookie})[2], gw.NEEDS_HTTPS.encode()):
                self.assertIn(b'href="%s"' % path.encode(), page)
        self.assertEqual(self.req("GET", "/icons/favicon.svg")[0], 401)       # only those names, nothing else

    def test_nothing_about_versions_before_signing_in(self):
        st, h, _ = self.req("GET", "/healthz")
        self.assertEqual(h["Server"].strip(), "gpuwatch")

    def test_too_many_sign_in_tries_are_refused(self):
        with mock.patch.object(self.hub.auth, "per_client", gw.Throttle(1, 60.0)):
            self.assertIsNone(self.login("wrong"))
            st, h, body = self.req("POST", "/login", "password=ci+passphrase", {"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(st, 429)                             # even the right password has to wait
            self.assertNotIn("Set-Cookie", h)
            self.assertGreater(int(h["Retry-After"]), 0)
            self.assertIn(b"Too many sign-in attempts", body)
        self.assertTrue(self.login("ci passphrase"))
        st, _, _ = self.req("POST", "/login", "password=x", {"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "abc"})
        self.assertIn(st, (303, 400))                             # a nonsense length is not a crash

    def test_sign_in_tries_are_counted_per_visitor_behind_a_trusted_proxy(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        try_ = lambda fwd: self.req("POST", "/login", "password=wrong", dict(form, **{"X-Forwarded-For": fwd}))[0]
        with mock.patch.object(self.hub.auth, "per_client", gw.Throttle(1, 60.0)), \
                mock.patch.object(self.hub.auth, "everyone", gw.Throttle(50, 1.0)):
            with mock.patch.object(self.hub, "trusted_proxies", gw.parse_nets("127.0.0.1")):
                self.assertEqual([try_("10.0.0.1"), try_("10.0.0.1"), try_("10.0.0.2")], [303, 429, 303])
            self.assertEqual(try_("10.0.0.3"), 303)               # no trusted proxy: counted as 127.0.0.1 ...
            self.assertEqual(try_("10.0.0.4"), 429)               # ... whatever the header claims

    def test_the_collector_can_be_downloaded_for_a_locked_install(self):
        self.assertEqual(self.req("GET", "/collector.py")[0], 401)
        self.assertEqual(self.req("GET", "/collector.py", headers={"Authorization": "Bearer apitoken"})[0], 401)
        code = self.get("/config")[1]["install_code"]
        self.assertEqual(self.get("/config")[1]["install_code"], code)        # the same one until it is half an hour old
        st, _, body = self.req("GET", "/collector.py", headers={"Authorization": "Bearer " + code})
        self.assertEqual(st, 200)
        with mock.patch("time.time", return_value=time.time() + 1900):
            newer = self.hub.install_code()
            self.assertNotEqual(newer, code)
            self.assertTrue(self.hub.install_code_ok("Bearer " + code))     # the older one works until its hour is up
        with mock.patch("time.time", return_value=time.time() + 3700):
            self.assertFalse(self.hub.install_code_ok("Bearer " + code))
            self.assertTrue(self.hub.install_code_ok("Bearer " + newer))
        with open(gw.__file__, "rb") as f:
            self.assertEqual(body, f.read())
        import hashlib
        self.assertEqual(self.get("/config")[1]["collector_sha256"], hashlib.sha256(body).hexdigest())

    def test_the_account_script_is_handed_out_filled_in(self):
        cfg = self.get("/config")[1]
        self.assertEqual(self.req("GET", "/setup.sh")[0], 401)
        self.assertEqual(self.req("GET", "/setup.sh", headers={"Authorization": "Bearer apitoken"})[0], 401)
        st, _, body = self.req("GET", "/setup.sh", headers={"Authorization": "Bearer " + cfg["install_code"]})
        self.assertEqual(st, 200)
        import hashlib
        self.assertEqual(hashlib.sha256(body).hexdigest(), cfg["setup_sha256"])
        text = body.decode()
        self.assertNotIn("__", text.replace("__file__", ""))                  # every placeholder was filled in
        self.assertIn(cfg["pubkey"], text)
        self.assertIn(cfg["collector_sha256"], text)
        self.assertIn('ACCOUNT="${GPUW_ACCOUNT:-%s}"' % cfg["ssh_user"], text)
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
            f.write(text)
        try:
            self.assertEqual(subprocess.run(["bash", "-n", f.name]).returncode, 0)
            r = subprocess.run(["bash", f.name, "status"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            if os.geteuid() != 0:
                self.assertIn("run it with sudo", r.stderr)                   # and it does nothing without it
        finally:
            os.remove(f.name)

    def test_the_update_button(self):
        hosts = self.get("/config")[1]["hosts"]
        old = next(m["target"] for m in self.get("/fleet")[1]["machines"] if m["snap"]["rev"] != gw.COLLECTOR_REV)
        self.assertEqual(self.req("POST", "/update", body=json.dumps({"targets": hosts}), headers={"Content-Type": "application/json", "X-Gpuwatch": "1"})[0], 403)
        self.assertEqual(self.post("/update", {"targets": hosts}, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.post("/update", {"targets": hosts})[1]["started"], 0)       # no signed collector in this build
        self.assertEqual(self.post("/update", {"targets": "x"})[0], 400)
        with mock.patch.object(self.hub, "signed", {"rev": gw.COLLECTOR_REV, "code": "", "sig": ""}), mock.patch.object(sys, "stderr", new=mock.MagicMock()):
            self.assertEqual(self.post("/update", {"targets": hosts})[1]["started"], 1)   # only the one that is behind
            end = time.time() + 10
            snap = lambda: next(m["snap"] for m in self.get("/fleet")[1]["machines"] if m["target"] == old)
            while time.time() < end and snap()["rev"] != gw.COLLECTOR_REV:
                time.sleep(0.2)
            self.assertEqual((snap()["rev"], snap()["update"]), (gw.COLLECTOR_REV, None))

    def test_security_events_are_logged_and_sent(self):
        got = []

        class Phone:
            server = "x"

            def notify(self, title, message, priority=3, tags=()):
                got.append((title, message, priority))

            def status(self):
                return {}
        hosts = self.get("/config")[1]["hosts"]
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        with mock.patch.object(self.hub, "alerts", Phone()), mock.patch.object(sys, "stderr", new=mock.MagicMock()):
            self.req("POST", "/login", "password=ci+passphrase", form)
            self.post("/config", {"hosts": hosts + ["10.0.0.99"]})
            self.post("/config", {"hosts": hosts})
            self.post("/config", {"hosts": hosts})                            # nothing changed: nothing said
            self.post("/hostkey", {"target": hosts[0]})
            with mock.patch.object(self.hub.auth, "per_client", gw.Throttle(1, 60.0)), mock.patch.object(self.hub, "last_flood_alert", 0.0):
                for _ in range(3):
                    self.req("POST", "/login", "password=wrong", form)
            titles = [t for t, _, _ in got]
            self.assertEqual(titles, ["gpuwatch: new sign-in", "gpuwatch: machine list changed", "gpuwatch: machine list changed",
                                      "gpuwatch: new host key trusted", "gpuwatch: too many sign-in attempts"])
            self.assertIn("added 10.0.0.99", got[1][1])
            self.assertIn("removed 10.0.0.99", got[2][1])
            self.assertNotIn("ci passphrase", " ".join(m for _, m, _ in got))
            got.clear()
            with mock.patch.object(self.hub, "security_alerts", False):
                self.req("POST", "/login", "password=ci+passphrase", form)
            self.assertEqual(got, [])                                         # GPUWATCH_ALERT_SECURITY=0: log only

    def test_sign_out_everywhere(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        a = self.login("ci passphrase")
        b = self.login("ci passphrase")
        ok = lambda c: self.req("GET", "/config", headers={"Cookie": c})[0]
        self.assertEqual((ok(a), ok(b)), (200, 200))
        h = {"Cookie": a, "Content-Type": "application/json"}
        self.assertEqual(self.req("POST", "/logout-all", "{}", h)[0], 403)                     # needs the header, like every change
        try:
            st, hdr, _ = self.req("POST", "/logout-all", "{}", dict(h, **{"X-Gpuwatch": "1"}))
            self.assertEqual(st, 200)
            self.assertIn("Max-Age=0", hdr["Set-Cookie"])
            self.assertEqual((ok(a), ok(b), ok(self.cookie)), (401, 401, 401))
        finally:
            type(self).cookie = self.login("ci passphrase")                   # the other tests share one sign-in
        self.assertEqual(ok(self.cookie), 200)

    def test_the_whole_fleet_in_one_answer(self):
        self.assertEqual(self.req("GET", "/fleet")[0], 401)
        self.assertEqual(self.req("GET", "/fleet", headers={"Authorization": "Bearer apitoken"})[0], 401)
        st, fleet = self.get("/fleet")
        self.assertEqual(st, 200)
        self.assertEqual([m["target"] for m in fleet["machines"]], self.hub.hosts)       # in the machine list's order
        nas = next(m for m in fleet["machines"] if m["target"] == "10.0.0.10")["snap"]
        self.assertEqual((nas["hostname"], nas["gpus_expected"]), ("nas", 1))
        with mock.patch.object(self.hub, "stale_after", -1):
            stalled = self.get("/fleet")[1]["machines"][0]
            self.assertIn("stalled", stalled["error"])
            self.assertNotIn("snap", stalled)
        # compressed for a browser that says it can take it
        import gzip
        st, h, raw = self.req("GET", "/fleet", headers={"Cookie": self.cookie, "Accept-Encoding": "gzip"})
        self.assertEqual(h.get("Content-Encoding"), "gzip")
        self.assertEqual(len(json.loads(gzip.decompress(raw))["machines"]), len(self.hub.hosts))
        self.assertLess(len(raw), len(json.dumps(fleet)))
        self.assertIsNone(self.req("GET", "/healthz", headers={"Accept-Encoding": "gzip"})[1].get("Content-Encoding"))   # small answers are left alone

    def test_the_machine_limit(self):
        hosts = self.get("/config")[1]["hosts"]
        try:
            with mock.patch.object(self.hub, "max_machines", len(hosts) + 2), mock.patch.object(sys, "stderr", new=mock.MagicMock()):
                st, cfg = self.post("/config", {"hosts": hosts + ["10.77.0.%d" % i for i in range(1, 6)]})
                self.assertEqual(len(cfg["hosts"]), len(hosts) + 2)
                self.assertEqual(cfg["max_machines"], len(hosts) + 2)
        finally:
            with mock.patch.object(sys, "stderr", new=mock.MagicMock()):
                self.post("/config", {"hosts": hosts})

    def test_https_only_takes_no_session_over_plain_http(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        with mock.patch.object(self.hub, "https_only", True):
            self.assertEqual(self.get("/config")[0], 401)
            self.assertEqual(self.get("/config", **{"X-Forwarded-Proto": "https"})[0], 200)
            st, h, body = self.req("POST", "/login", "password=ci+passphrase", form)
            self.assertEqual(st, 403)
            self.assertNotIn("Set-Cookie", h)
            self.assertIn(b"not\nencrypted", body)
            self.assertNotIn(b"<form", self.req("GET", "/login")[2])
            st, h, _ = self.req("POST", "/login", "password=ci+passphrase", dict(form, **{"X-Forwarded-Proto": "https"}))
            self.assertIn("Secure", h["Set-Cookie"])
            self.assertEqual(self.req("GET", "/metrics", headers={"Authorization": "Bearer apitoken"})[0], 200)   # the token still works
            with mock.patch.object(self.hub, "trusted_proxies", gw.parse_nets("10.9.9.9")):
                self.assertEqual(self.get("/config", **{"X-Forwarded-Proto": "https"})[0], 401)   # only the proxy is believed
            with mock.patch.object(self.hub, "trusted_proxies", gw.parse_nets("127.0.0.1")):
                self.assertEqual(self.get("/config", **{"X-Forwarded-Proto": "https"})[0], 200)
        self.assertEqual(self.get("/config")[0], 200)

    def test_arguments_can_be_hidden(self):
        with mock.patch.object(self.hub, "hide_args", True):
            deadline = time.time() + 5
            while time.time() < deadline:
                cmds = [p["command"] for p in self.get("/proxy/10.0.0.10/stats")[1]["procs"]]
                if not any("rtsp" in c for c in cmds):
                    break
                time.sleep(0.1)
            self.assertIn("ffmpeg", cmds)
            self.assertIn("Plex Transcoder", cmds)
            self.assertFalse([c for c in cmds if "rtsp" in c])

    def test_child_processes_do_not_get_the_secrets(self):
        self.assertIn("GPUWATCH_PASSWORD", os.environ)
        self.assertFalse([k for k in self.hub.child_env if k.startswith("GPUWATCH_")])
        self.assertIn("PATH", self.hub.child_env)

    def test_api_token_is_read_only(self):
        tok = {"Authorization": "Bearer apitoken"}
        self.assertEqual(self.req("GET", "/metrics", headers=tok)[0], 200)
        self.assertEqual(self.req("GET", "/api/summary/gpu-rig", headers=tok)[0], 200)
        self.assertEqual(self.req("GET", "/config", headers=tok)[0], 401)
        self.assertEqual(self.req("POST", "/config", "{}", dict(tok, **{"X-Gpuwatch": "1"}))[0], 403)

    def test_changes_need_the_header_and_the_same_origin(self):
        hosts = self.get("/config")[1]["hosts"]
        self.assertEqual(self.post("/config", {"hosts": hosts}, **{"X-Gpuwatch": None})[0], 403)
        self.assertEqual(self.post("/config", {"hosts": hosts}, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.post("/hostkey", {"target": hosts[0]}, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.post("/config", {"hosts": "nope"})[0], 400)
        st, cfg = self.post("/config", {"hosts": hosts}, Origin="http://127.0.0.1:%d" % self.port)
        self.assertEqual((st, cfg["hosts"]), (200, hosts))

    def test_machine_data(self):
        st, snap = self.get("/proxy/10.0.0.10/stats")
        self.assertEqual(st, 200)
        self.assertEqual(snap["hostname"], "nas")
        self.assertIn("enc", snap["gpus"][0])
        self.assertIn("energy_wh", snap)
        st, hist = self.get("/proxy/10.0.0.10/history")
        self.assertTrue(hist["gpus"]["0"])
        st, long = self.get("/proxy/10.0.0.10/long")
        self.assertEqual((st, long["step"]), (200, 60))
        self.assertEqual(self.get("/proxy/10.9.9.9/stats")[0], 403)
        self.assertEqual(self.get("/proxy/10.0.0.10/secrets")[0], 404)
        st, one = self.get("/api/summary/nas")
        self.assertEqual((st, one["status"]), (200, "online"))
        self.assertEqual(self.get("/api/summary")[1]["machines"], 7)
        self.assertIn(b"gpuwatch_gpu_encoder_utilization_percent", self.get("/metrics")[1])

    def test_host_key_can_be_forgotten(self):
        kh = self.hub.known_hosts
        with open(kh, "w") as f:
            f.write("10.0.0.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPUWATCHTESTKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
                    "10.0.0.30 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPUWATCHTESTKEYyyyyyyyyyyyyyyyyyyyyyyyyyyyy\n")
        self.assertEqual(self.post("/hostkey", {"target": "10.9.9.9"})[0], 404)
        self.assertEqual(self.post("/hostkey", {"target": "-oProxyCommand=id"})[0], 404)
        self.assertEqual(self.post("/hostkey", {"target": "10.0.0.10"})[0], 200)
        with open(kh) as f:
            left = f.read()
        self.assertNotIn("10.0.0.10 ", left)
        self.assertIn("10.0.0.30 ", left)

    def test_a_stalled_machine_is_reported(self):
        r = self.hub.remotes["10.0.0.32"]
        with mock.patch.object(self.hub, "stale_after", -1):
            self.assertTrue(r.stalled())
            st, body = self.get("/proxy/10.0.0.32/stats")
            self.assertEqual(st, 502)
            self.assertIn("stalled", body["error"])
            self.assertIn('gpuwatch_up{target="10.0.0.32",host="10.0.0.32"} 0.0', gw.prometheus(self.hub.snapshots()).decode())
        self.assertEqual(self.get("/proxy/10.0.0.32/stats")[0], 200)

    def test_history_is_written_and_read_back(self):
        deadline = time.time() + 5                    # energy needs two samples
        while time.time() < deadline and not self.hub.remotes["10.0.0.30"].energy_wh >= 0.001:
            time.sleep(0.05)
        self.hub.save_state()
        with open(self.hub.history_path) as f:
            saved = json.load(f)["machines"]
        self.assertEqual(sorted(saved), sorted(self.hub.hosts))
        self.assertGreater(saved["10.0.0.30"]["energy_wh"], 0)
        self.assertEqual(os.stat(self.hub.history_path).st_mode & 0o777, 0o600)
        # what a restarted hub loads is what was saved
        self.assertEqual(gw.LongHist(saved["10.0.0.30"]["long"]).dump(), saved["10.0.0.30"]["long"])


class BigFleets(unittest.TestCase):
    def test_simulated_rigs(self):
        rigs = gw.demo_rigs(300)
        self.assertEqual(len({t for t, _, _ in rigs}), 300)
        for t, _, _ in rigs:
            self.assertEqual(gw.norm_target(t), t)
        self.assertEqual(gw.demo_rigs(0), [])
        snap = gw.Demo("rig5").collect()
        self.assertEqual(len(snap["gpus"]), 8)
        self.assertEqual([g["fan"] for g in snap["gpus"]].count(0), 1)

    def remote(self):
        r = object.__new__(gw.Remote)             # no connection: only what a snapshot does to its state
        r.hub, r.lock, r.hist, r.long = mock.Mock(stale_after=60), threading.Lock(), {}, gw.LongHist()
        r.snap, r.err, r.energy_wh, r.energy_since, r.last_ts, r.gpus_max, r.gpus_full_at = None, None, 0.0, 0.0, 0.0, 0, 0.0
        r.hub.hide_args, r.hub.signed, r.update = False, None, None
        return r

    def test_the_number_of_gpus_a_machine_should_have(self):
        r = self.remote()
        gpus = lambda n: {"gpus": [{"index": i, "util": 50} for i in range(n)]}
        t0 = 1000000.0
        with mock.patch("time.time", return_value=t0):
            r._ingest(gpus(4))
            self.assertEqual(r.view()[0]["gpus_expected"], 4)
        with mock.patch("time.time", return_value=t0 + 30):
            r._ingest(gpus(3))                                           # a card dropped out: four are still expected
            self.assertEqual(r.view()[0]["gpus_expected"], 4)
        with mock.patch("time.time", return_value=t0 + 86400 + 60):
            r._ingest(gpus(3))                                           # a day later, three is how this machine is
            self.assertEqual(r.view()[0]["gpus_expected"], 3)
        with mock.patch("time.time", return_value=t0 + 86400 + 90):
            r._ingest(gpus(6))                                           # more cards than before: expected at once
            self.assertEqual(r.view()[0]["gpus_expected"], 6)
            saved = r.dump()
        self.assertEqual(saved["gpus_max"], 6)
        r2 = self.remote()
        r2.gpus_max, r2.gpus_full_at = int(gw.fnum(saved["gpus_max"])), gw.fnum(saved["gpus_full_at"])    # as Remote.__init__ reads them back
        with mock.patch("time.time", return_value=t0 + 86400 + 120):
            r2._ingest(gpus(5))
            self.assertEqual(r2.view()[0]["gpus_expected"], 6)


class InstalledCollector(unittest.TestCase):
    """Locked machines: the collector is a file on the machine, and what the hub pipes in is data."""

    def test_pins_are_read_from_what_the_hub_sends(self):
        pins = [{"name": "oMLX", "url": "http://localhost:8000", "key": "sk-x"}]
        with open(gw.__file__) as f:
            sent = f.read().replace('PINS_JSON = "[]"', "PINS_JSON = %r" % json.dumps(pins), 1)      # as Remote._run does
        self.assertEqual(gw.pins_from(sent), pins)
        with open(gw.__file__) as f:
            self.assertEqual(gw.pins_from(f.read()), [])
        for bad in ("", "PINS_JSON = __import__('os').system('id')", "PINS_JSON = '{\"a\": 1}'", "PINS_JSON = '[1, \"x\"]'", "PINS_JSON = 5"):
            self.assertEqual(gw.pins_from(bad), [], bad)

    def test_code_sent_by_the_hub_is_not_run(self):
        d = tempfile.mkdtemp()
        marker = os.path.join(d, "ran")
        evil = "open(%r, 'w').close()\nPINS_JSON = '[]'\n" % marker
        try:
            for args, runs in ((["-"], True), ([gw.__file__, "--stream", "--installed", "--demo", "nvidia1", "--interval", "0.1"], False)):
                p = subprocess.Popen([sys.executable] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, universal_newlines=True)
                p.stdin.write(evil)
                p.stdin.close()
                line = p.stdout.readline()
                p.kill()
                p.wait()
                p.stdout.close()
                self.assertEqual(os.path.exists(marker), runs, args)       # "python3 -" runs what it is sent; the installed copy doesn't
                if not runs:
                    self.assertTrue(json.loads(line)["installed"])
                if os.path.exists(marker):
                    os.remove(marker)
        finally:
            shutil.rmtree(d, ignore_errors=True)


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class SignedUpdates(unittest.TestCase):
    """A locked machine's own checks, with real keys and signatures."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        with open(gw.__file__) as f:
            cls.code = f.read()
        for k in ("release", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(cls.dir, k)], check=True)
        with open(os.path.join(cls.dir, "release.pub")) as f:
            cls.pub = f.read().strip()
        cls.newer = cls.at(gw.COLLECTOR_REV + 1)
        cls.sig = cls.sign(cls.newer)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def at(cls, rev):
        return cls.code.replace("COLLECTOR_REV = %d\n" % gw.COLLECTOR_REV, "COLLECTOR_REV = %d\n" % rev, 1).encode()

    @classmethod
    def sign(cls, code, key="release", ns=gw.SIGN_NAMESPACE):
        r = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-n", ns, "-f", os.path.join(cls.dir, key)], input=code, stdout=subprocess.PIPE, check=True)
        return r.stdout.decode()

    def machine(self, signers=True):
        d = tempfile.mkdtemp(dir=self.dir)
        me = os.path.join(d, "gpuwatch.py")
        with open(me, "w") as f:
            f.write(self.code)
        if signers:
            with open(os.path.join(d, "update-key"), "w") as f:
                f.write(gw.signers_line(self.pub))
        return me, os.path.join(d, "update-key")

    def installed_rev(self, me):
        with open(me) as f:
            return gw.rev_of(f.read())

    def test_a_signed_newer_collector_is_installed(self):
        me, signers = self.machine()
        self.assertEqual(gw.apply_update(self.newer, self.sig, me, signers), (gw.COLLECTOR_REV + 1, None))
        self.assertEqual(self.installed_rev(me), gw.COLLECTOR_REV + 1)
        self.assertEqual(self.installed_rev(me + ".old"), gw.COLLECTOR_REV)
        self.assertEqual(os.stat(me).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(os.path.dirname(me))), ["gpuwatch.py", "gpuwatch.py.old", "update-key"])

    def test_everything_else_is_refused(self):
        older, same = self.at(gw.COLLECTOR_REV - 1), self.at(gw.COLLECTOR_REV)
        broken = b"COLLECTOR_REV = 99\nraise SystemExit(1)\n"
        lying = self.at(gw.COLLECTOR_REV + 2).replace(b'"kind": "nvidia"', b'"kind": "x"')      # changed after signing
        for what, code, sig, why in (
                ("changed code", self.newer + b"\n", self.sig, "signature"), ("another file's signature", lying, self.sig, "signature"),
                ("another key", self.newer, self.sign(self.newer, "other"), "signature"),
                ("signed for something else", self.newer, self.sign(self.newer, ns="git"), "signature"),
                ("no signature", self.newer, "", "signature"), ("nothing", b"", self.sig, "damaged"),
                ("an older release", older, self.sign(older), "not newer"), ("the same release", same, self.sign(same), "not newer"),
                ("one that does not run", broken, self.sign(broken), "did not work")):
            me, signers = self.machine()
            rev, err = gw.apply_update(code, sig, me, signers)
            self.assertIsNone(rev, what)
            self.assertIn(why, err, what)
            self.assertEqual(self.installed_rev(me), gw.COLLECTOR_REV, what)
            self.assertFalse(os.path.exists(me + ".new"), what)
        me, signers = self.machine(signers=False)                                  # not set up for it: not even a good one
        self.assertIn("does not accept", gw.apply_update(self.newer, self.sig, me, signers)[1])
        self.assertEqual(self.installed_rev(me), gw.COLLECTOR_REV)

    def test_the_account_script_keeps_the_key_line_whole(self):
        with open(os.path.join(os.path.dirname(gw.__file__), "scripts", "gpuwatch-account.sh")) as f:
            text = f.read().replace("__SIGNERS__", gw.signers_line(self.pub).strip())
        lines = "\n".join(l for l in text.splitlines() if l.startswith("SIGNERS="))
        out = subprocess.run(["bash", "-c", lines + "\nprintf '%s\\n' \"$SIGNERS\""], stdout=subprocess.PIPE, universal_newlines=True).stdout
        self.assertEqual(out, gw.signers_line(self.pub))

    def test_the_message_is_read_as_data(self):
        line = "UPDATE_JSON = %r\n" % json.dumps({"code": base64.b64encode(b"x").decode(), "sig": "s"})
        self.assertEqual(gw.update_from(self.code + "\n" + line), (b"x", "s"))
        self.assertIsNone(gw.update_from(self.code))                              # the collector's own source is not mistaken for one
        for bad in ("UPDATE_JSON = __import__('os').system('id')", "UPDATE_JSON = '[]'", "UPDATE_JSON = 'x"):
            self.assertEqual(gw.update_from(bad), (b"", ""))

    def test_from_the_hub_to_the_machine(self):
        """The hub's real session code against a real installed collector; only ssh itself is replaced."""
        for signers, want in ((True, gw.COLLECTOR_REV + 1), (False, gw.COLLECTOR_REV)):
            me, _ = self.machine(signers)
            bindir = tempfile.mkdtemp(dir=self.dir)
            with open(os.path.join(bindir, "ssh"), "w") as f:
                f.write("#!/bin/sh\nexec %s %s --stream --installed --interval 0.2\n" % (sys.executable, me))
            os.chmod(os.path.join(bindir, "ssh"), 0o755)
            hub = gw.Hub.__new__(gw.Hub)
            hub.demo_fleet, hub.ssh_user, hub.interval, hub.remote_args, hub.script, hub.pins = False, "u", 1.0, "", self.code, {}
            hub.key = hub.known_hosts = "/dev/null"
            hub.hide_args, hub.stale_after = False, 60
            hub.lock, hub.update_lock, hub.hosts = threading.Lock(), threading.Lock(), ["10.0.0.9"]
            hub.signed = {"rev": gw.COLLECTOR_REV + 1, "code": base64.b64encode(self.newer).decode(), "sig": self.sig}
            hub.child_env = dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"])
            with mock.patch.object(sys, "stderr", new=mock.MagicMock()):
                r = gw.Remote(hub, "10.0.0.9")
                hub.remotes = {"10.0.0.9": r}
                try:
                    def wait(ok):
                        end = time.time() + 40
                        while time.time() < end and not ok():
                            time.sleep(0.1)
                        self.assertTrue(ok())
                    wait(lambda: r.view()[0])
                    self.assertEqual(r.view()[0]["can_update"], signers)
                    self.assertEqual(hub.update_collectors({"10.0.0.9", "10.9.9.9"}), 1 if signers else 0)
                    if signers:
                        self.assertEqual(hub.update_collectors({"10.0.0.9"}), 0)              # already on its way
                        wait(lambda: (r.view()[0] or {}).get("rev") == want)
                        self.assertEqual((r.view()[0]["can_update"], r.view()[0]["update"]), (False, None))
                finally:
                    r.close()
            self.assertEqual(self.installed_rev(me), want)

    def test_the_hub_only_uses_a_signed_collector_that_checks_out(self):
        app = tempfile.mkdtemp(dir=self.dir)
        os.mkdir(os.path.join(app, "signed"))
        same = self.at(gw.COLLECTOR_REV)

        def load(code, sig, key):
            with open(os.path.join(app, "signed", "collector.py"), "wb") as f:
                f.write(code)
            with open(os.path.join(app, "signed", "collector.py.sig"), "w") as f:
                f.write(sig)
            with mock.patch.object(gw, "HERE", app), mock.patch.object(gw, "RELEASE_KEY", key), mock.patch.object(sys, "stderr", new=mock.MagicMock()):
                return gw.Hub._signed_collector(None)
        got = load(same, self.sign(same), self.pub)
        self.assertEqual((got["rev"], base64.b64decode(got["code"])), (gw.COLLECTOR_REV, same))
        self.assertIsNone(load(same, self.sign(same, "other"), self.pub))
        self.assertIsNone(load(same, self.sign(same), ""))
        self.assertIsNone(load(self.newer, self.sig, self.pub))                    # of another revision than this hub's
        with mock.patch.object(gw, "HERE", self.dir):
            self.assertIsNone(gw.Hub._signed_collector(None))                      # an image without one


class ServerLimits(unittest.TestCase):
    def test_one_client_cannot_take_every_thread(self):
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        class Small(gw.Server):
            MAX_PER_CLIENT = 2
        srv = Small(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        def get():
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("GET", "/")
                return c.getresponse().status
            except (OSError, http.client.HTTPException):
                return None
            finally:
                c.close()
        hanging = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]      # connected, sending nothing
        try:
            deadline = time.time() + 5
            while srv._busy_total < 2 and time.time() < deadline:
                time.sleep(0.02)
            self.assertIsNone(get())                 # the third one is closed without getting a thread
            for s in hanging:
                s.close()
            while srv._busy_total and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(get(), 200)             # and the count goes back down
            while srv._busy_total and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual((srv._busy_total, srv._busy), (0, {}))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
