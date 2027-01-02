#!/usr/bin/env python3
"""
gpuwatch - nvtop-style live GPU stats for NVIDIA and Apple Silicon machines, collected over SSH.

This one file is both halves:

  hub        (--hub)     the web server. Keeps one SSH session per machine, pipes this file into the
                         remote python3 and reads one JSON snapshot per line back.
  collector  (--stream)  what runs on each machine, in memory, for as long as the SSH session lasts.
                         With --installed it is a copy kept on the machine: what the hub pipes in is then
                         only read for the pinned services and never run.
      NVIDIA (Linux):        nvidia-smi (plus /proc/meminfo where the GPU shares the system's memory: DGX Spark)
      Apple Silicon (macOS): ioreg (utilization + GPU memory in use), sysctl (wired limit),
                             top (processes, CPU, RAM), the SMC (chip temperatures),
                             powermetrics (clock/power, root only)
      Memory pressure:       /proc/meminfo, /proc/pressure/memory and /proc/vmstat on Linux; sysctl on macOS
      CPU (any machine):     /proc/stat, /proc/cpuinfo, /sys cpufreq and hwmon on Linux; top and sysctl on macOS

Hub endpoints (all need a sign-in; /metrics and /api/summary also take the API token)
  /                              dashboard (dashboard.html next to this file)
  /config                GET     machine list, pins, hub key
                         POST    {"hosts": [...], "pins": {...}} to save them
  /hostkey               POST    {"target": "..."} forget a machine's pinned SSH host key
  /ntfy-test             POST    send a test alert
  /collector.py                  this file, for installing the collector on a machine (session or install code)
  /setup.sh                      scripts/gpuwatch-account.sh with this hub's key and checksum filled in (same)
  /logout-all            POST    sign every browser out
  /fleet                         latest snapshot of every machine in one answer (what the dashboard polls)
  /proxy/<machine>/stats         latest snapshot of one machine
  /proxy/<machine>/history       last 15 minutes, one point per sample
  /proxy/<machine>/long          last 24 hours, one point per minute
  /metrics                       Prometheus
  /api/summary[/<machine>]       flat JSON for Homepage-style widgets

Standard library only. Python 3.8+.
"""
import argparse
import ast
import base64
import gzip
import hashlib
import hmac
import ipaddress
import json
import math
import os
import random
import re
import secrets
import shutil
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2.12.0"
# Raise this whenever the collector's side of this file changes (what runs on a machine). A locked machine keeps
# its own copy, and the dashboard only asks for it to be updated when this number differs, not at every release.
COLLECTOR_REV = 5
# Public half of the key that releases of the collector are signed with ("ssh-ed25519 AAAA..."). Empty: no signed
# updates. A machine does not go by this line: it trusts the key in its own ~/.gpuwatch/update-key and nothing else.
RELEASE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINQ5BB+qMNHWrwSxWBr53iXOTugxFxEUDUeM6m6pUK+I"
SIGN_NAMESPACE = "gpuwatch-collector"
HERE = os.path.dirname(os.path.abspath(__file__))
MiB = 1024 ** 2
GiB = 1024 ** 3
DEFAULT_PORT = 9180
HISTORY_SECONDS = 900
LONG_STEP = 60               # seconds per point in the 24 h history
LONG_KEEP = 86400
PINS_JSON = "[]"          # replaced per machine by the hub with that machine's pinned services


# ----------------------------------------------------------------------------- helpers

def run(cmd, timeout=8):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""


def num(s):
    if s is None:
        return None
    s = str(s).strip()
    if not s or s.startswith("[") or s.upper() in ("N/A", "NOT SUPPORTED"):
        return None
    try:
        return float(s)
    except ValueError:
        return None


def parse_size(s):
    """'180G', '5243M+', '12K-', '980B' -> bytes"""
    m = re.match(r"\s*([\d.]+)([BKMGT]?)", s or "")
    if not m:
        return None
    mult = {"": 1, "B": 1, "K": 1024, "M": MiB, "G": GiB, "T": 1024 ** 4}[m.group(2)]
    return int(float(m.group(1)) * mult)


# A flag or VAR=value whose name ends in a secret-looking word, with or without a prefix:
#   --api-key X, --hf-token=X, OPENAI_API_KEY=X, AWS_SECRET_ACCESS_KEY=X, Authorization: Bearer X
# Names that merely contain such a word (--max-tokens, --api-key-file, --tokenizer) are left alone.
_SECRET_WORDS = (r"api[-_]?key|apikey|access[-_]?token|auth[-_]?token|token|secret(?:[-_](?:access[-_])?key)?|"
                 r"password|passwd|pwd|passphrase|bearer|credentials?|private[-_]?key")
_SECRET_RE = re.compile(
    r"(?i)((?:--?)?\b[\w.-]*?(?:" + _SECRET_WORDS + r")(?:\s*[=:]\s*|\s+))(\"[^\"]*\"|'[^']*'|\S+)")
_ENV_KEY_RE = re.compile(r"(\b[A-Z][A-Z0-9_]*_KEY=)(\"[^\"]*\"|'[^']*'|\S+)")      # STRIPE_KEY=..., SIGNING_KEY=...
_URL_CRED_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@")
# an Authorization header of any scheme (Basic carries the password itself), and curl-style -u user:password
_AUTH_HDR_RE = re.compile(r"(?i)(\bauthorization\s*[:=]\s*(?:(?:basic|bearer|digest|token|negotiate)\s+)?)\S+")
_USER_PASS_RE = re.compile(r"((?:^|\s)(?:-u|--user)(?:\s+|=)[^\s:]+:)\S+")
_PASS_FLAG_RE = re.compile(r"((?:^|\s)--?[\w-]*pass(?:\s+|=)|\bsshpass\s+-p\s*)(\"[^\"]*\"|'[^']*'|\S+)")     # --pass X, sshpass -p X


def redact(cmd):
    """Hide values of secret-looking flags/env assignments and URL credentials in a command line."""
    if not cmd:
        return cmd
    cmd = _SECRET_RE.sub(lambda m: m.group(1) + "***", str(cmd))
    cmd = _ENV_KEY_RE.sub(lambda m: m.group(1) + "***", cmd)
    cmd = _AUTH_HDR_RE.sub(lambda m: m.group(1) + "***", cmd)
    cmd = _USER_PASS_RE.sub(lambda m: m.group(1) + "***", cmd)
    cmd = _PASS_FLAG_RE.sub(lambda m: m.group(1) + "***", cmd)
    return _URL_CRED_RE.sub(lambda m: m.group(1) + "***@", cmd)


def env_on(name):
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no", "off")


def program_only(cmd):
    """A command line cut down to the program: 'python3 -m vllm.server --api-key x' -> 'python3 -m vllm.server'.
    For GPUWATCH_HIDE_ARGS: redaction is pattern matching, this shows no arguments at all."""
    t = str(cmd or "").split()
    if not t:
        return ""
    base = t[0].rsplit("/", 1)[-1]
    if base == "Plex" and len(t) > 1 and t[1] == "Transcoder":      # a program with a space in its name
        return "Plex Transcoder"
    if re.match(r"^python[\d.]*$", base) and len(t) > 1:
        if t[1] == "-m" and len(t) > 2:
            return "%s -m %s" % (base, t[2])
        if not t[1].startswith("-"):
            return "%s %s" % (base, t[1].rsplit("/", 1)[-1])
    return base


def totp(secret, counter, digits=6):
    """RFC 6238 code (HMAC-SHA1, as every authenticator app expects) for one 30-second step."""
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    at = mac[-1] & 15
    return "%0*d" % (digits, (struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 10 ** digits)


def fnum(v):
    """A finite number, or None. Used on values that came from a machine (untrusted)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return float(v) if math.isfinite(v) else None


def write_private(path, obj, indent=None):
    """Write JSON readable only by this user, replacing the old file in one step."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)          # also when a leftover .tmp with wider permissions was reused
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=indent)
    os.replace(tmp, path)


class LineStream:
    """Keeps one long-running command alive and hands each line it prints to on_line.

    Some builds only flush their output in bursts when it goes to a pipe, and some don't support
    looping at all. Either way `ok` turns False after a few tries and the caller polls instead.
    """

    def __init__(self, cmd, on_line, quiet=6.0, on_dead=None):
        self.cmd, self.on_line, self.quiet, self.on_dead = cmd, on_line, quiet, on_dead
        self.ok, self.last, self.proc, self.closed = True, 0.0, None, False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        fails = 0
        while fails < 3 and not self.closed:
            t0 = time.time()
            try:
                p = subprocess.Popen(self.cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, universal_newlines=True, bufsize=1)
            except Exception:
                break
            self.proc = p

            def read(p=p):
                try:
                    for line in p.stdout:
                        self.last = time.time()
                        try:
                            self.on_line(line)
                        except Exception:
                            pass
                except Exception:
                    pass
            th = threading.Thread(target=read, daemon=True)
            th.start()
            stalled = False
            while p.poll() is None:
                time.sleep(0.5)
                if time.time() - max(self.last, t0) > self.quiet:
                    stalled = True
                    try:
                        p.kill()
                    except Exception:
                        pass
                    break
            th.join(2)
            try:
                p.stdout.close()
            except Exception:
                pass
            fails = fails + 1 if (stalled or time.time() - t0 < 10) else 0
            time.sleep(1)
        self.ok = False
        if self.on_dead and not self.closed:
            self.on_dead()

    def fresh(self, age):
        return self.ok and time.time() - self.last <= age

    def close(self):
        self.closed = True
        try:
            if self.proc:
                self.proc.kill()
        except Exception:
            pass


# ----------------------------------------------------------------------------- Linux host

def parse_proc_stat(text):
    """`/proc/stat` -> {"cpu": (total, idle), "cpu0": (...), ...} (jiffies since boot)."""
    out = {}
    for line in text.splitlines():
        if not line.startswith("cpu"):
            continue
        p = line.split()
        try:
            vals = [int(x) for x in p[1:]]
        except ValueError:
            continue
        if len(vals) < 4:
            continue
        # user nice system idle iowait irq softirq steal (guest time is already counted in user/nice)
        out[p[0]] = (sum(vals[:8]), vals[3] + (vals[4] if len(vals) > 4 else 0))
    return out


def busy_pct(prev, cur):
    """Percent busy between two (total, idle) readings, or None."""
    if not prev or not cur:
        return None
    dt, di = cur[0] - prev[0], cur[1] - prev[1]
    if dt <= 0:
        return None
    return max(0.0, min(100.0, 100.0 * (dt - di) / dt))


# ARM's /proc/cpuinfo has no model name, only part numbers (implementer 0x41 = Arm)
ARM_PARTS = {0xd08: "Cortex-A72", 0xd0b: "Cortex-A76", 0xd0c: "Neoverse-N1", 0xd40: "Neoverse-V1",
             0xd42: "Cortex-A78AE", 0xd49: "Neoverse-N2", 0xd4f: "Neoverse-V2", 0xd85: "Cortex-X925",
             0xd87: "Cortex-A725"}


def arm_model(parts):
    """CPU part numbers, one per core -> "10x Cortex-X925 + 10x Cortex-A725", or None if one is unknown."""
    names = [ARM_PARTS.get(p) for p in parts]
    if not names or None in names:
        return None
    kinds = sorted(set(names), key=lambda n: (-names.count(n), "-X" not in n, n))
    return " + ".join("%dx %s" % (names.count(n), n) for n in kinds)


def parse_cpuinfo(text):
    """`/proc/cpuinfo` -> (model name or None, physical cores or None)."""
    model, cores, phys, core, impl, parts = None, set(), None, None, None, []
    for line in text.splitlines() + [""]:
        if not line.strip():
            if phys is not None or core is not None:
                cores.add((phys, core))
            phys, core = None, None
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k in ("model name", "Model", "cpu model", "Hardware") and v and not model:
            model = v
        elif k == "physical id":
            phys = v
        elif k == "core id":
            core = v
        elif k == "CPU implementer":
            impl = v.lower()
        elif k == "CPU part" and impl == "0x41":
            try:
                parts.append(int(v, 16))
            except ValueError:
                parts.append(None)
    model = model or arm_model(parts)
    return (re.sub(r"\s+", " ", model)[:80] if model else None), (len(cores) or None)


# hwmon drivers that report the CPU package (and the sensor label to prefer when there are several)
CPU_HWMON = {"coretemp": ("Package id",), "k10temp": ("Tdie", "Tctl"), "zenpower": ("Tdie", "Tctl"),
             "cpu_thermal": (), "cpu-thermal": (), "soc_thermal": (), "soc-thermal": ()}
# DGX Spark: every zone's type is "acpitz"; the ACPI device name says what it measures (hottest E/P core per cluster)
SPARK_CPU_ZONES = ("TS0E", "TS0P", "TS1E", "TS1P")
CPU_THERMAL_ZONES = ("x86_pkg_temp", "cpu-thermal", "cpu_thermal", "soc-thermal", "soc_thermal", "cpu")


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except (OSError, UnicodeDecodeError):
        return ""


def find_cpu_temp_files(sysfs="/sys"):
    """The sysfs files (millidegrees C) that give the CPU temperature, readable by any user. [] if none."""
    found = []
    base = os.path.join(sysfs, "class", "hwmon")
    try:
        hwmons = sorted(os.listdir(base))
    except OSError:
        hwmons = []
    for h in hwmons:
        d = os.path.join(base, h)
        name = _read(os.path.join(d, "name"))
        if name not in CPU_HWMON:
            continue
        try:
            inputs = sorted(f for f in os.listdir(d) if re.match(r"^temp\d+_input$", f))
        except OSError:
            continue
        labels = {f: _read(os.path.join(d, f.replace("_input", "_label"))) for f in inputs}
        pick = []
        for want in CPU_HWMON[name]:
            pick = [f for f in inputs if labels[f].startswith(want)]
            if pick:
                break
        found += [os.path.join(d, f) for f in (pick or inputs[:1])]
    if found:
        return found
    base = os.path.join(sysfs, "class", "thermal")
    try:
        zones = sorted(os.listdir(base))
    except OSError:
        zones = []
    for z in zones:
        if _read(os.path.join(base, z, "type")) in CPU_THERMAL_ZONES:
            found.append(os.path.join(base, z, "temp"))
    if not found:
        found = [os.path.join(base, z, "temp") for z in zones
                 if re.split(r"[.\\/]", _read(os.path.join(base, z, "device/path")))[-1] in SPARK_CPU_ZONES]
    return found[:4]


def parse_psi(text):
    """`/proc/pressure/memory` -> {"some10", "some60", "full10"}: % of the last 10 / 60 s that some / all tasks
    waited for memory. None for what the kernel doesn't say."""
    def avg(kind, secs):
        m = re.search(r"^%s\b.*?\bavg%d=([\d.]+)" % (kind, secs), text, re.M)
        return num(m.group(1)) if m else None
    return {"some10": avg("some", 10), "some60": avg("some", 60), "full10": avg("full", 10)}


# When a Linux machine counts as short of memory. Waiting for memory alone only says that programs are slowed
# down: a machine can do that with half its RAM available, while it swaps.
MEM_STALL = 10.0        # % of the time spent waiting for memory from which it counts
MEM_LOW = 0.10          # less than this share of the RAM available, and programs waiting: critical
MEM_VERY_LOW = 0.04     # less than this share available: critical, whether or not programs wait


def memory_level(psi, available, total):
    """normal / warning / critical for a Linux machine, or None if it reports nothing to go by.
    Without a figure for available RAM it is never critical, as nothing shows that the RAM is running out."""
    share = available / total if available is not None and total else None
    if share is not None and (share < MEM_VERY_LOW or (share < MEM_LOW and (psi["full10"] or 0) >= MEM_STALL)):
        return "critical"
    if psi["some10"] is None:
        return None if share is None else "normal"
    # the minute's average as well, so that a burst of a few seconds doesn't count
    slow = psi["some10"] >= MEM_STALL and (psi["some60"] is None or psi["some60"] >= MEM_STALL)
    return "warning" if slow else "normal"


def parse_mac_memory(text):
    """`sysctl vm.swapusage kern.memorystatus_vm_pressure_level` -> the swap and pressure part of the host block."""
    out = dict(NO_PRESSURE)
    for field, word in (("swap_used", "used"), ("swap_total", "total")):
        m = re.search(r"\b%s = ([\d.,]+[BKMGT]?)" % word, text)
        out[field] = parse_size(m.group(1).replace(",", ".")) if m else None
    m = re.search(r"pressure_level: (\d+)", text)
    out["mem_pressure"] = {"1": "normal", "2": "warning", "4": "critical"}.get(m.group(1)) if m else None
    return out


# mem_pressure: normal / warning / critical, or None where the machine doesn't say. Linux only: mem_available (bytes),
# mem_stall (% of the last 10 s in which some task waited for memory), swap_in and swap_out (MB/s right now)
NO_PRESSURE = {"swap_used": None, "swap_total": None, "mem_pressure": None, "mem_stall": None,
               "mem_available": None, "swap_in": None, "swap_out": None}


def load_avg():
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except (OSError, AttributeError):
        return None


class LinuxHost:
    def __init__(self, proc="/proc", sysfs="/sys"):
        self.proc, self.sysfs = proc, sysfs
        self.prev_cpu = {}
        self.prev_proc = {}
        self.prev_swap = None       # (time, pages swapped in, pages swapped out) at the last sample
        self.clk = os.sysconf("SC_CLK_TCK")
        self.page = os.sysconf("SC_PAGE_SIZE")      # not 4 KB everywhere: some ARM kernels use 16 or 64
        self.model, self.cores = parse_cpuinfo(_read(os.path.join(proc, "cpuinfo")))
        self.temp_files = find_cpu_temp_files(sysfs)
        self.max_clock = None
        # the fastest core's limit: on big.LITTLE CPUs cpu0 can be a slow core
        khz = [num(_read(os.path.join(d, "cpufreq/cpuinfo_max_freq"))) for d in self._cpu_dirs()]
        if any(khz):
            self.max_clock = round(max(k for k in khz if k) / 1000.0)

    def _cpu_dirs(self):
        base = os.path.join(self.sysfs, "devices/system/cpu")
        try:
            return [os.path.join(base, c) for c in os.listdir(base) if re.match(r"^cpu\d+$", c)][:1024]
        except OSError:
            return []

    def cpu_usage(self):
        """(total %, [per-core %]) since the last call; None and [] on the first call."""
        cur = parse_proc_stat(_read(os.path.join(self.proc, "stat")))
        total = busy_pct(self.prev_cpu.get("cpu"), cur.get("cpu"))
        names = sorted((k for k in cur if k != "cpu"), key=lambda k: int(k[3:]) if k[3:].isdigit() else 1 << 20)
        per = [busy_pct(self.prev_cpu.get(k), cur[k]) for k in names] if self.prev_cpu else []
        self.prev_cpu = cur
        return total, ([None if v is None else round(v, 1) for v in per] if any(v is not None for v in per) else [])

    def clock(self):
        """Average current clock of all cores in MHz (cpufreq, else /proc/cpuinfo), or None."""
        vals = []
        for d in self._cpu_dirs():
            v = num(_read(os.path.join(d, "cpufreq/scaling_cur_freq")))
            if v:
                vals.append(v / 1000.0)
        if not vals:
            for line in _read(os.path.join(self.proc, "cpuinfo")).splitlines():
                if line.startswith("cpu MHz"):
                    v = num(line.partition(":")[2])
                    if v:
                        vals.append(v)
        return round(sum(vals) / len(vals)) if vals else None

    def temp(self):
        vals = [v / 1000.0 for v in (num(_read(f)) for f in self.temp_files) if v is not None and v > 0]
        return round(max(vals), 1) if vals else None

    def meminfo(self):
        """/proc/meminfo in bytes. MemAvailable is estimated where an old kernel or a container leaves it out."""
        info = {k: int(v) * 1024 for k, v in
                re.findall(r"^(\w+):\s+(\d+)", _read(os.path.join(self.proc, "meminfo")), re.M)}
        if "MemAvailable" not in info and "MemFree" in info:
            info["MemAvailable"] = max(0, info["MemFree"] + info.get("Buffers", 0) + info.get("Cached", 0) - info.get("Shmem", 0))
        return info

    def mem(self, info=None):
        info = info or self.meminfo()
        total, available = info.get("MemTotal"), info.get("MemAvailable")
        return (None if total is None or available is None else max(0, total - available)), total

    def zfs_cache(self):
        """Bytes of ZFS's read cache (ARC) that it gives back when programs need them. Linux doesn't count them
        as available, so a healthy ZFS server would look as if it had next to no memory left."""
        arc = dict(re.findall(r"^(size|c_min)\s+\d+\s+(\d+)", _read(os.path.join(self.proc, "spl/kstat/zfs/arcstats")), re.M))
        return max(0, int(arc["size"]) - int(arc["c_min"])) if len(arc) == 2 else 0

    def swap_traffic(self, now=None):
        """(in, out) in MB/s since the last call. None on the first call, after a counter reset, or without vmstat."""
        now = time.monotonic() if now is None else now
        got = dict(re.findall(r"^(pswpin|pswpout) (\d+)", _read(os.path.join(self.proc, "vmstat")), re.M))
        prev, self.prev_swap = self.prev_swap, (now, int(got["pswpin"]), int(got["pswpout"])) if len(got) == 2 else None
        if not prev or not self.prev_swap or now <= prev[0]:
            return None, None
        pages = [self.prev_swap[i] - prev[i] for i in (1, 2)]
        if min(pages) < 0:
            return None, None
        return tuple(round(n * self.page / 1e6 / (now - prev[0]), 1) for n in pages)

    def pressure(self, info=None):
        """Swap, available RAM and how much work is waiting for memory (PSI, the kernel's own count). Any user may read these."""
        out = dict(NO_PRESSURE)
        info = info or self.meminfo()
        if "SwapTotal" in info and "SwapFree" in info:
            out["swap_total"] = info["SwapTotal"]
            out["swap_used"] = max(0, info["SwapTotal"] - info["SwapFree"])
        out["swap_in"], out["swap_out"] = self.swap_traffic()
        total = info.get("MemTotal")
        if total and "MemAvailable" in info:
            out["mem_available"] = min(total, info["MemAvailable"] + self.zfs_cache())
        psi = parse_psi(_read(os.path.join(self.proc, "pressure/memory")))
        out["mem_stall"] = psi["some10"]
        out["mem_pressure"] = memory_level(psi, out["mem_available"], total)
        return out

    def proc_info(self, pid):
        d = {"user": "?", "cpu": None, "host_mem": None, "command": "?"}
        try:
            import pwd
            st = os.stat("/proc/%d" % pid)
            try:
                d["user"] = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                d["user"] = str(st.st_uid)
            with open("/proc/%d/stat" % pid) as f:
                s = f.read()
            fields = s[s.rfind(")") + 2:].split()
            ticks = int(fields[11]) + int(fields[12])
            now = time.time()
            prev = self.prev_proc.get(pid)
            if prev:
                d["cpu"] = 100.0 * (ticks - prev[0]) / self.clk / max(now - prev[1], 1e-3)
            self.prev_proc[pid] = (ticks, now)
            with open("/proc/%d/status" % pid) as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        d["host_mem"] = int(line.split()[1]) * 1024
                        break
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
            if not cmd:
                with open("/proc/%d/comm" % pid) as f:
                    cmd = f.read().strip()
            d["command"] = redact(cmd)[:500]
        except Exception:
            pass
        return d

    def prune(self, keep):
        for pid in list(self.prev_proc):
            if pid not in keep:
                del self.prev_proc[pid]

    def sample(self):
        """(host, cpu): the host block every snapshot has had, and the CPU details next to it."""
        util, per = self.cpu_usage()
        info = self.meminfo()
        used, total = self.mem(info)
        cpu = {"model": self.model, "cores": self.cores, "threads": len(per) or os.cpu_count(),
               "util": None if util is None else round(util, 1), "per_core": per,
               "clock": self.clock(), "clock_max": self.max_clock, "temp": self.temp(), "load": load_avg()}
        return dict(self.pressure(info), cpu=cpu["util"], mem_used=used, mem_total=total), cpu


# ----------------------------------------------------------------------------- NVIDIA

GPU_FIELDS = ("index,name,uuid,utilization.gpu,memory.used,memory.total,temperature.gpu,"
              "power.draw,power.limit,fan.speed,clocks.gr,clocks.mem,"
              "pcie.link.gen.current,pcie.link.width.current")


def parse_gpu_row(line):
    """One CSV line of `nvidia-smi --query-gpu=GPU_FIELDS --format=csv,noheader,nounits` -> dict, or None."""
    p = [x.strip() for x in line.split(",")]
    if len(p) < 14:
        return None
    try:
        idx = int(p[0])
    except ValueError:
        return None
    mu, mt = num(p[4]), num(p[5])
    return {
        "index": idx, "name": p[1], "uuid": p[2],
        "util": num(p[3]),
        "mem_used": mu * MiB if mu is not None else None,
        "mem_total": mt * MiB if mt is not None else None,
        "temp": num(p[6]), "power": num(p[7]), "power_limit": num(p[8]),
        "fan": num(p[9]), "clock_gr": num(p[10]), "clock_mem": num(p[11]),
        "bus": ("PCIe GEN %s@%sx" % (p[12], p[13])) if num(p[12]) else None,
        "unified": no_own_memory(line),
    }


def no_own_memory(line):
    """True if a GPU_FIELDS row says memory reporting is not supported, which is what GPUs without memory of
    their own answer (GB10 in the DGX Spark). Errors such as "[Unknown Error]" don't count."""
    p = [x.strip().strip("[]").upper() for x in line.split(",")]
    return len(p) >= 14 and all(v in ("N/A", "NOT SUPPORTED") for v in p[4:6])


def use_unified_memory(gpu, host):
    """Fill in a GPU that shares the system's memory with the machine's own numbers (everything in use, CPU and GPU)."""
    gpu.update(mem_used=host.get("mem_used"), mem_total=host.get("mem_total"), unified_total=host.get("mem_total"),
               bus="Unified memory")


class DmonParser:
    """`nvidia-smi dmon -s ut` lines -> (gpu index, {enc, dec, pcie_rx, pcie_tx}).

    The columns differ between driver versions (newer ones add jpg and ofa), so they are read from
    the "# gpu sm mem enc dec ... rxpci txpci" header instead of being assumed.
    """

    def __init__(self):
        self.cols = None

    def feed(self, line):
        s = line.strip()
        if not s:
            return None
        if s.startswith("#"):
            names = [n.lower() for n in s.lstrip("#").split()]
            if names and names[0] == "gpu":
                self.cols = names
            return None
        parts = s.split()
        if not self.cols or not parts[0].isdigit() or len(parts) < len(self.cols):
            return None
        row = dict(zip(self.cols, parts))
        return int(parts[0]), {"enc": num(row.get("enc")), "dec": num(row.get("dec")),
                               "pcie_rx": num(row.get("rxpci")), "pcie_tx": num(row.get("txpci"))}


class Nvidia:
    """nvidia-smi is kept running in loop mode (one process for GPU stats, one for dmon) instead of being
    started again every second. If loop mode doesn't work on a machine, each falls back to one run per sample."""

    DMON = ["nvidia-smi", "dmon", "-s", "ut"]

    def __init__(self, interval=1.0):
        self.host = LinuxHost()
        self.max_age = max(3.0, 3 * interval)
        self.rows = {}          # index -> (time, row) from the looping query
        self.dmon = {}          # index -> (time, {enc, dec, pcie_rx, pcie_tx})
        self.dparse = DmonParser()
        self.gstream = LineStream(
            ["nvidia-smi", "--query-gpu=" + GPU_FIELDS, "--format=csv,noheader,nounits",
             "-lms", str(max(250, int(interval * 1000)))], self._on_gpu, quiet=max(6.0, 4 * interval))
        self.dstream = LineStream(self.DMON, self._on_dmon,
                                  on_dead=lambda: threading.Thread(target=self._dmon_poll, daemon=True).start())

    def _on_gpu(self, line):
        row = parse_gpu_row(line)
        if row:
            self.rows[row["index"]] = (time.time(), row)

    def _on_dmon(self, line):
        r = self.dparse.feed(line)
        if r:
            self.dmon[r[0]] = (time.time(), r[1])

    def _dmon_poll(self):
        """Fallback: one short dmon run per second."""
        fails = 0
        while fails < 5:
            out = run(self.DMON + ["-c", "1"], timeout=15)
            before = len(self.dmon), max([t for t, _ in self.dmon.values()] or [0])
            for l in out.splitlines():
                self._on_dmon(l)
            after = len(self.dmon), max([t for t, _ in self.dmon.values()] or [0])
            fails = 0 if after != before else fails + 1
            time.sleep(1)

    def close(self):
        self.gstream.close()
        self.dstream.close()

    def _gpu_rows(self):
        now = time.time()
        if self.gstream.ok:
            rows = [r for t, r in list(self.rows.values()) if now - t <= self.max_age]
            if rows:
                return sorted(rows, key=lambda r: r["index"])
        out = run(["nvidia-smi", "--query-gpu=" + GPU_FIELDS, "--format=csv,noheader,nounits"])
        return [r for r in (parse_gpu_row(l) for l in out.strip().splitlines()) if r]

    def collect(self):
        now = time.time()
        gpus, by_uuid, unified = [], {}, []
        for row in self._gpu_rows():
            g = dict(row)
            if g.pop("unified"):
                unified.append(g)
            by_uuid[g.pop("uuid")] = g["index"]
            t, d = self.dmon.get(g["index"]) or (0, {})
            if now - t > 5:
                d = {}
            g.update(pcie_rx=d.get("pcie_rx"), pcie_tx=d.get("pcie_tx"), enc=d.get("enc"), dec=d.get("dec"))
            gpus.append(g)

        procs, seen = [], set()
        out = run(["nvidia-smi", "--query-compute-apps=pid,gpu_uuid,used_memory",
                   "--format=csv,noheader,nounits"])
        for line in out.strip().splitlines():
            p = [x.strip() for x in line.split(",")]
            if len(p) < 3:
                continue
            try:
                pid = int(p[0])
            except ValueError:
                continue
            seen.add(pid)
            used = num(p[2])
            info = self.host.proc_info(pid)
            procs.append(dict(info, pid=pid, dev=by_uuid.get(p[1]), type="Compute",
                              gpu_mem=used * MiB if used is not None else None))
        self.host.prune(seen)
        procs.sort(key=lambda x: (x["dev"] if x["dev"] is not None else 99, -(x["gpu_mem"] or 0)))
        host, cpu = self.host.sample()
        if len(unified) == 1:       # with several, the same memory would be counted more than once
            use_unified_memory(unified[0], host)
        return {"kind": "nvidia", "host": host, "cpu": cpu, "gpus": gpus, "procs": procs}


# ----------------------------------------------------------------------------- Apple Silicon

class MacTemps:
    """GPU and CPU temperature of an Apple Silicon Mac, from the system management controller (AppleSMC).

    Read only, and any user may do it: no sudo and nothing to install. The chip has many sensors, named by a
    four-letter key: Tg.. sit on the GPU, Tp.. and Te.. on the CPU's cores. Which ones exist differs per chip, so
    they are looked up once at the start. A temperature here is the average of its sensors.
    """
    # one message to the SMC, the 80-byte SMCKeyData_t: key, data size, data type, command, index, value
    SIZE, KEY, DSIZE, DTYPE, RESULT, COMMAND, INDEX, VALUE = 80, 0, 28, 32, 40, 42, 44, 48
    READ, BY_INDEX, INFO = 5, 8, 9
    GROUPS = {"Tg": "gpu", "Tp": "cpu", "Te": "cpu"}

    def __init__(self, call=None):
        self.call = call or self._open()
        self.keys = {"gpu": [], "cpu": []}
        if self.call:
            self._find()

    @staticmethod
    def _open():
        """A function that sends one message to the SMC and returns its answer (None if refused), or None."""
        import ctypes                   # here, not at the top: only a Mac needs it
        kit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
        me = ctypes.c_uint.in_dll(ctypes.CDLL("/usr/lib/libSystem.B.dylib"), "mach_task_self_").value
        u32, ptr = ctypes.c_uint32, ctypes.c_void_p
        kit.IOServiceMatching.restype, kit.IOServiceMatching.argtypes = ptr, [ctypes.c_char_p]
        kit.IOServiceGetMatchingServices.argtypes = [u32, ptr, ctypes.POINTER(u32)]
        kit.IOIteratorNext.restype, kit.IOIteratorNext.argtypes = u32, [u32]
        kit.IOServiceOpen.argtypes = [u32, u32, u32, ctypes.POINTER(u32)]
        kit.IOServiceClose.argtypes = kit.IOObjectRelease.argtypes = [u32]
        kit.IOConnectCallStructMethod.argtypes = [u32, u32, ptr, ctypes.c_size_t, ptr, ctypes.POINTER(ctypes.c_size_t)]

        def sender(conn):
            def call(msg):
                out, size = ctypes.create_string_buffer(MacTemps.SIZE), ctypes.c_size_t(MacTemps.SIZE)
                if kit.IOConnectCallStructMethod(conn, 2, bytes(msg), MacTemps.SIZE, out, ctypes.byref(size)):
                    return None
                return out.raw
            return call

        it = u32(0)
        if kit.IOServiceGetMatchingServices(0, kit.IOServiceMatching(b"AppleSMC"), ctypes.byref(it)):
            return None
        found = None
        while True:
            service = kit.IOIteratorNext(it)
            if not service:
                break
            conn = u32(0)
            if found is None and not kit.IOServiceOpen(service, me, 0, ctypes.byref(conn)):
                call = sender(conn.value)
                if MacTemps._count(call):       # several services can match: keep the one that knows its keys
                    found = call
                else:
                    kit.IOServiceClose(conn)
            kit.IOObjectRelease(service)
        kit.IOObjectRelease(it)
        return found

    @staticmethod
    def _message(command, key=0, size=0, index=0):
        msg = bytearray(MacTemps.SIZE)
        struct.pack_into("<I", msg, MacTemps.KEY, key)
        struct.pack_into("<I", msg, MacTemps.DSIZE, size)
        struct.pack_into("<B", msg, MacTemps.COMMAND, command)
        struct.pack_into("<I", msg, MacTemps.INDEX, index)
        return msg

    @classmethod
    def _ask(cls, call, *args, **kw):
        out = call(cls._message(*args, **kw))
        return out if out and len(out) == cls.SIZE and out[cls.RESULT] == 0 else None

    @classmethod
    def _count(cls, call):
        """How many keys this SMC has (0: not an SMC that answers)."""
        out = cls._ask(call, cls.READ, int.from_bytes(b"#KEY", "big"), 4)
        return min(int.from_bytes(out[cls.VALUE:cls.VALUE + 4], "big"), 20000) if out else 0

    def _find(self):
        for i in range(self._count(self.call)):
            out = self._ask(self.call, self.BY_INDEX, index=i)
            if not out:
                continue
            key = struct.unpack_from("<I", out, self.KEY)[0]
            group = self.GROUPS.get(key.to_bytes(4, "big")[:2].decode("latin-1"))
            info = self._ask(self.call, self.INFO, key) if group else None
            if info and struct.unpack_from("<II", info, self.DSIZE) == (4, int.from_bytes(b"flt ", "big")):
                self.keys[group].append(key)

    def read(self):
        """{"gpu": degrees C or None, "cpu": the same}"""
        res = {}
        for group, keys in self.keys.items():
            vals = []
            for key in keys:
                out = self._ask(self.call, self.READ, key, 4)
                v = struct.unpack_from("<f", out, self.VALUE)[0] if out else 0.0
                if 5 < v < 130:                 # a sensor of a part that is switched off reads 0
                    vals.append(v)
            res[group] = round(sum(vals) / len(vals), 1) if vals else None
        return res


class Apple:
    def __init__(self, nprocs=10):
        self.nprocs = nprocs
        self.memsize = int(num(run(["sysctl", "-n", "hw.memsize"])) or 0)
        self.chip = run(["sysctl", "-n", "machdep.cpu.brand_string"]).strip() or "Apple Silicon"
        sc = lambda k: int(num(run(["sysctl", "-n", k])) or 0) or None
        # performance and efficiency cores (hw.perflevel0 / 1); the clock would need root, so none
        self.cpu_static = {"model": self.chip, "cores": sc("hw.physicalcpu"), "threads": sc("hw.logicalcpu"),
                           "p_cores": sc("hw.perflevel0.physicalcpu"), "e_cores": sc("hw.perflevel1.physicalcpu")}
        self.lock = threading.Lock()
        self.pm = {}
        self.temps = {}
        self.top = {"procs": [], "cpu": None, "mem_used": None}
        threading.Thread(target=self._top_loop, daemon=True).start()
        threading.Thread(target=self._temp_loop, daemon=True).start()
        # powermetrics needs root: run directly as root, or via passwordless sudo if allowed
        self.pm_cmd = None
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.pm_cmd = ["powermetrics"]
        elif shutil.which("sudo"):
            self.pm_cmd = ["sudo", "-n", "/usr/bin/powermetrics"]
        if self.pm_cmd:
            threading.Thread(target=self._pm_loop, daemon=True).start()

    def wired_limit(self):
        v = num(run(["sysctl", "-n", "iogpu.wired_limit_mb"]))
        if v and v > 0:
            return int(v * MiB), False
        # macOS default when unset: about 2/3 of RAM up to 36 GB, about 3/4 above that
        frac = 0.75 if self.memsize > 36 * GiB else 2.0 / 3.0
        return int(self.memsize * frac), True

    def _temp_loop(self):
        try:
            smc = MacTemps()
        except Exception:
            return                      # no temperatures; everything else still works
        while any(smc.keys.values()):
            try:
                temps = smc.read()
            except Exception:
                temps = {}
            with self.lock:
                self.temps = temps
            time.sleep(1)

    def _top_loop(self):
        while True:
            out = run(["top", "-l", "2", "-s", "1", "-n", str(self.nprocs), "-o", "mem",
                       "-stats", "pid,user,cpu,mem,command"], timeout=20)
            try:
                self._parse_top(out)
            except Exception:
                pass
            time.sleep(1)

    def _parse_top(self, out):
        lines = out.splitlines()
        hdr = [i for i, l in enumerate(lines) if re.match(r"\s*PID\s+USER", l)]
        procs = []
        if hdr:
            for l in lines[hdr[-1] + 1:]:
                parts = l.split(None, 4)
                if len(parts) < 5 or not parts[0].isdigit():
                    continue
                procs.append({"pid": int(parts[0]), "user": parts[1], "cpu": num(parts[2]),
                              "host_mem": parse_size(parts[3]), "command": parts[4].strip(),
                              "dev": None, "type": "Unified", "gpu_mem": None})
        if procs:   # full command lines
            out2 = run(["ps", "-o", "pid=,command=", "-p", ",".join(str(p["pid"]) for p in procs)])
            full = {}
            for l in out2.splitlines():
                parts = l.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    full[int(parts[0])] = parts[1]
            for p in procs:
                p["command"] = redact(full.get(p["pid"], p["command"]))[:500]
        cpu = re.findall(r"CPU usage:\s*([\d.]+)% user,\s*([\d.]+)% sys", out)
        mem = re.findall(r"PhysMem:\s*(\S+) used", out)
        pressure = parse_mac_memory(run(["sysctl", "vm.swapusage", "kern.memorystatus_vm_pressure_level"]))
        with self.lock:
            self.top = {"procs": procs,
                        "cpu": (float(cpu[-1][0]) + float(cpu[-1][1])) if cpu else None,
                        "mem_used": parse_size(mem[-1]) if mem else None, "pressure": pressure}

    def _pm_loop(self):
        while True:
            out = run(self.pm_cmd + ["--samplers", "gpu_power,thermal", "-i", "1000", "-n", "1"],
                      timeout=20)
            if "GPU" not in out:
                with self.lock:
                    self.pm = {}
                time.sleep(60)  # not permitted (yet): no root / no sudo rule. Retry so a new rule is picked up.
                continue
            d = {}
            m = re.search(r"GPU HW active frequency:\s*([\d.]+)\s*MHz", out)
            if m:
                d["freq"] = float(m.group(1))
            m = re.search(r"GPU Power:\s*([\d.]+)\s*mW", out)
            if m:
                d["power"] = float(m.group(1)) / 1000.0
            m = re.search(r"Current pressure level:\s*(\w+)", out)
            if m:
                d["thermal"] = m.group(1)
            with self.lock:
                self.pm = d
            time.sleep(1)

    def collect(self):
        out = run(["ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator"])
        stats = {}
        m = re.search(r'"PerformanceStatistics"\s*=\s*\{(.*?)\}', out)
        if m:
            for k, v in re.findall(r'"([^"]+)"\s*=\s*(\d+)', m.group(1)):
                stats[k] = int(v)
        cores = re.search(r'"gpu-core-count"\s*=\s*(\d+)', out)
        limit, is_default = self.wired_limit()
        with self.lock:
            pm, top, temps = dict(self.pm), dict(self.top), dict(self.temps)
        gpu = {
            "index": 0, "name": self.chip,
            "util": stats.get("Device Utilization %"),
            # "Alloc system memory" = memory held for the GPU (model weights, KV cache): the VRAM-like
            # number. "In use system memory" only counts what is being touched right now.
            "mem_used": stats.get("Alloc system memory", stats.get("In use system memory")),
            "mem_in_use": stats.get("In use system memory"),
            "mem_total": limit, "mem_total_is_default": is_default,
            "unified_total": self.memsize,
            "temp": temps.get("gpu"), "thermal": pm.get("thermal"),
            "power": pm.get("power"), "power_limit": None,
            "fan": None, "clock_gr": pm.get("freq"), "clock_mem": None,
            "bus": ("%d-core GPU" % int(cores.group(1))) if cores else "Unified memory",
        }
        host = dict(top.get("pressure") or NO_PRESSURE, cpu=top["cpu"], mem_used=top["mem_used"], mem_total=self.memsize)
        cpu = dict(self.cpu_static, util=None if top["cpu"] is None else round(min(100.0, top["cpu"]), 1),
                   per_core=[], clock=None, clock_max=None, temp=temps.get("cpu"), load=load_avg())
        return {"kind": "apple", "host": host, "cpu": cpu, "gpus": [gpu], "procs": top["procs"],
                "power_metrics": bool(pm)}


# ----------------------------------------------------------------------------- no GPU

class HostOnly:
    def __init__(self):
        self.host = LinuxHost() if sys.platform.startswith("linux") else None

    def collect(self):
        if self.host:
            h, cpu = self.host.sample()
        else:
            h = {"cpu": None, "mem_used": None, "mem_total": None}
            cpu = {"model": None, "cores": None, "threads": os.cpu_count(), "util": None, "per_core": [],
                   "clock": None, "clock_max": None, "temp": None, "load": load_avg()}
        return {"kind": "none", "host": h, "cpu": cpu, "gpus": [], "procs": []}


# ----------------------------------------------------------------------------- demo data

class Demo:
    """Fake data for trying the dashboard without hardware: --demo nvidia4 | apple"""

    # per mode: CPU model, physical cores, threads, base clock, max clock, idle temperature (None: not readable)
    CPUS = {"nvidia1": ("AMD EPYC 7302P 16-Core Processor", 16, 32, 2950, 3300, 41),
            "applemax": ("Apple M5 Max", 16, 16, None, None, None),
            "nas": ("Intel(R) Xeon(R) E-2388G CPU @ 3.20GHz", 8, 16, 3200, 5100, 38),
            "invoke": ("AMD Ryzen 9 7950X 16-Core Processor", 16, 32, 4500, 5881, 45),
            "apple": ("Apple M5 Ultra", 32, 32, None, None, None),
            "spark": ("10x Cortex-X925 + 10x Cortex-A725", None, 20, 2800, 3900, 44)}

    def __init__(self, mode):
        self.mode = mode
        self.t0 = time.time()

    def collect(self):
        snap = self._collect()
        t = time.time() - self.t0
        model, cores, threads, clk, clk_max, temp = self.CPUS.get(
            self.mode, ("Intel(R) Celeron(R) G5905 CPU @ 3.50GHz", 2, 2, 3500, 3500, 40) if self.mode.startswith("rig")
            else ("AMD EPYC 7543 32-Core Processor", 32, 64, 2800, 3700, 44))
        util = fnum(snap["host"].get("cpu")) or 0.0
        per = [round(max(0.0, min(100.0, util + 18 * math.sin(t / 3 + i * 1.3) + random.uniform(-4, 4)
                                   + (55 if i == int(t / 8) % threads else 0))), 1) for i in range(threads)]
        apple = snap["kind"] == "apple"
        snap["cpu"] = {"model": model, "cores": cores, "threads": threads,
                       "p_cores": (cores * 3 // 4) if apple else None, "e_cores": (cores // 4) if apple else None,
                       "util": round(sum(per) / len(per), 1), "per_core": [] if apple else per,
                       "clock": None if apple else round(clk + (clk_max - clk) * min(1.0, util / 40)),
                       "clock_max": None if apple else clk_max,
                       "temp": round((temp or 36) + util * 0.6 + random.uniform(-1, 1), 1),
                       "load": [round(threads * util / 100 * f, 2) for f in (1.0, 0.92, 0.85)]}
        snap["host"]["cpu"] = snap["cpu"]["util"]
        # the Mac with little memory runs short of it now and then, so the demo shows what that looks like
        tight = self.mode == "applemax" and math.sin(t / 15) > -0.3
        snap["host"].update(swap_total=(4 if tight else 2) * GiB, swap_used=int(3.1 * GiB) if tight else 0,
                            mem_pressure="warning" if tight else "normal", mem_stall=None if apple else 0.0)
        if not apple:
            snap["host"].update(mem_available=snap["host"]["mem_total"] - snap["host"]["mem_used"], swap_in=0.0, swap_out=0.0)
        return snap

    def _rig(self, t, seed):
        """A mining rig: eight cards flat out. Rig 3 has lost a card, rig 5 has a fan that stopped."""
        rnd = random.Random(seed)
        gpus, procs = [], []
        for i in range(7 if seed == 3 and t > 20 else 8):        # the eighth card drops out after 20 seconds
            temp = 58 + rnd.randint(0, 9) + int(2 * math.sin(t / 20 + i))
            fan = 0 if (seed == 5 and i == 2) else 55 + rnd.randint(0, 25)
            if fan == 0:
                temp = 86
            gpus.append({"index": i, "name": "NVIDIA GeForce RTX 3070", "util": 100, "mem_used": int(5.6 * GiB), "mem_total": 8 * GiB,
                         "temp": temp, "power": 118 + rnd.randint(0, 8), "power_limit": 130, "fan": fan,
                         "clock_gr": 1100, "clock_mem": 7900, "bus": "PCIe GEN 1@1x", "pcie_rx": 1.0, "pcie_tx": 0.0})
            procs.append({"pid": 2200 + i, "user": "miner", "dev": i, "type": "Compute", "gpu_mem": int(5.5 * GiB), "cpu": 1.0,
                          "host_mem": int(310 * MiB), "command": "t-rex"})
        return {"kind": "nvidia", "host": {"cpu": 3.0, "mem_used": int(2.9 * GiB), "mem_total": int(7.7 * GiB)}, "gpus": gpus, "procs": procs}

    def _collect(self):
        t = time.time() - self.t0
        if self.mode.startswith("rig"):
            return self._rig(t, int(self.mode[3:] or 0))
        if self.mode == "nvidia1":
            util = max(0, min(100, 35 + 30 * math.sin(t / 7) + random.uniform(-6, 6)))
            return {"kind": "nvidia", "host": {"cpu": 4.0 + random.uniform(-1, 1), "mem_used": int(14.2 * GiB), "mem_total": int(125.8 * GiB)},
                    "gpus": [{"index": 0, "name": "NVIDIA CMP 170HX", "util": round(util), "mem_used": int(56.6 * GiB),
                              "mem_total": 64 * GiB, "temp": 36 + int(util / 10), "power": round(45 + util * 1.4), "power_limit": 250,
                              "fan": None, "clock_gr": 1140, "clock_mem": 1728, "bus": "PCIe GEN 2@16x",
                              "pcie_rx": round(120 + 80 * math.sin(t)), "pcie_tx": 64.0}],
                    "procs": [{"pid": 18342, "user": "llm", "dev": 0, "type": "Compute", "gpu_mem": int(56.4 * GiB), "cpu": 22.0,
                               "host_mem": int(9.1 * GiB), "command": "VLLM::EngineCore"}]}
        if self.mode == "spark":
            util = max(0, min(100, 70 + 25 * math.sin(t / 5) + random.uniform(-5, 5)))
            host = {"cpu": 6.0 + random.uniform(-2, 2), "mem_used": int((98.4 + math.sin(t / 9)) * GiB), "mem_total": int(121.7 * GiB)}
            gpu = {"index": 0, "name": "NVIDIA GB10", "util": round(util), "temp": 46 + int(util / 5),
                   "power": round(12 + util * 0.7, 1), "power_limit": None, "fan": None, "clock_gr": 2418, "clock_mem": None,
                   "pcie_rx": None, "pcie_tx": None}
            use_unified_memory(gpu, host)
            return {"kind": "nvidia", "host": host, "gpus": [gpu],
                    "procs": [{"pid": 7731, "user": "llm", "dev": 0, "type": "Compute", "gpu_mem": int(91.2 * GiB), "cpu": 34.0,
                               "host_mem": int(3.9 * GiB), "command": "VLLM::EngineCore"}]}
        if self.mode == "applemax":
            util = max(0, min(100, 20 + 25 * math.sin(t / 4) + random.uniform(-5, 5)))
            return {"kind": "apple", "host": {"cpu": 11.0 + random.uniform(-2, 2), "mem_used": int(31.5 * GiB), "mem_total": 36 * GiB},
                    "gpus": [{"index": 0, "name": "Apple M5 Max", "util": round(util), "mem_used": int(17.2 * GiB), "mem_in_use": int(1.1 * GiB),
                              "mem_total": int(24 * GiB), "mem_total_is_default": True, "unified_total": 36 * GiB,
                              "temp": round(41 + util * 0.4, 1), "thermal": "Nominal", "power": round(4 + util * 0.4, 1), "power_limit": None,
                              "fan": None, "clock_gr": 1296 if util > 5 else 338, "clock_mem": None, "bus": "32-core GPU"}],
                    "procs": [{"pid": 912, "user": "llm", "cpu": 35.0, "host_mem": int(9.8 * GiB), "dev": None, "type": "Unified", "gpu_mem": None,
                               "command": "/opt/homebrew/bin/llama-server -m models/gemma-4-12b-it-Q4_K_M.gguf --port 8001"},
                              {"pid": 913, "user": "llm", "cpu": 4.0, "host_mem": int(3.5 * GiB), "dev": None, "type": "Unified", "gpu_mem": None,
                               "command": "/Users/llm/mlx-tts/bin/python -m mlx_audio.server --port 8881"}],
                    "power_metrics": True}
        if self.mode == "nas":
            return {"kind": "nvidia", "host": {"cpu": 9.0 + random.uniform(-2, 2), "mem_used": int(88 * GiB), "mem_total": int(251 * GiB)},
                    "gpus": [{"index": 0, "name": "NVIDIA A2", "util": round(18 + 6 * math.sin(t / 3)), "mem_used": int(1.6 * GiB),
                              "mem_total": int(15 * GiB), "temp": 47, "power": 24.5, "power_limit": 60, "fan": None,
                              "clock_gr": 1770, "clock_mem": 6251, "bus": "PCIe GEN 4@8x", "pcie_rx": 42.0, "pcie_tx": 18.0,
                              "enc": round(12 + 5 * math.sin(t / 4)), "dec": round(31 + 8 * math.sin(t / 6))}],
                    "procs": [{"pid": 4100 + i, "user": "apps", "dev": 0, "type": "Compute", "gpu_mem": int(118 * MiB), "cpu": 6.0,
                               "host_mem": int(180 * MiB),
                               "command": "/usr/lib/ffmpeg/7.0/bin/ffmpeg -hwaccel cuda -rtsp_transport tcp -i rtsp://admin:***@10.0.50.%d:554/live0" % (21 + i)}
                              for i in range(4)] +
                             [{"pid": 5120, "user": "apps", "dev": 0, "type": "Compute", "gpu_mem": int(410 * MiB), "cpu": 18.0,
                               "host_mem": int(320 * MiB), "command": "/usr/lib/plexmediaserver/Plex Transcoder -codec:0 hevc_cuvid"}]}
        if self.mode == "invoke":
            util = max(0, min(100, 60 + 35 * math.sin(t / 4)))
            return {"kind": "nvidia", "host": {"cpu": 3.0, "mem_used": int(8.5 * GiB), "mem_total": int(125.8 * GiB)},
                    "gpus": [{"index": 0, "name": "NVIDIA CMP 170HX", "util": round(util), "mem_used": int(21.3 * GiB),
                              "mem_total": 64 * GiB, "temp": 41, "power": 160, "power_limit": 250, "fan": None,
                              "clock_gr": 1140, "clock_mem": 1728, "bus": "PCIe GEN 2@16x", "pcie_rx": 120.0, "pcie_tx": 12.0}],
                    "procs": [{"pid": 4412, "user": "llm", "dev": 0, "type": "Compute", "gpu_mem": int(21.1 * GiB), "cpu": 98.0,
                               "host_mem": int(6.2 * GiB), "command": "/home/llm/invokeai/.venv/bin/python /home/llm/invokeai/.venv/bin/invokeai-web"}]}
        if self.mode == "apple":
            util = max(0, min(100, 55 + 40 * math.sin(t / 6) + random.uniform(-8, 8)))
            gpus = [{"index": 0, "name": "Apple M5 Ultra", "util": round(util),
                     "mem_used": int(212.4 * GiB + 2 * GiB * math.sin(t / 9)),
                     "mem_in_use": int(3 * GiB), "mem_total": 240000 * MiB,
                     "mem_total_is_default": False, "unified_total": 256 * GiB,
                     "temp": round(39 + util * 0.4, 1), "thermal": "Nominal", "power": round(40 + util * 0.9, 1),
                     "power_limit": None, "fan": None, "clock_gr": 1380 if util > 5 else 338,
                     "clock_mem": None, "bus": "80-core GPU"}]
            procs = [
                {"pid": 812, "user": "llm", "cpu": 96.4, "host_mem": int(208.9 * GiB),
                 "command": "/Users/llm/models/.venv/bin/python -m tensorfold.server --port 8001",
                 "dev": None, "type": "Unified", "gpu_mem": None},
                {"pid": 640, "user": "llm", "cpu": 2.1, "host_mem": int(2.4 * GiB),
                 "command": "/Applications/oMLX.app/Contents/MacOS/oMLX", "dev": None,
                 "type": "Unified", "gpu_mem": None},
                {"pid": 401, "user": "_windowserver", "cpu": 3.0, "host_mem": int(0.6 * GiB),
                 "command": "WindowServer", "dev": None, "type": "Unified", "gpu_mem": None},
            ]
            return {"kind": "apple", "host": {"cpu": 9.5 + random.uniform(-2, 2),
                                              "mem_used": int(231 * GiB), "mem_total": 256 * GiB},
                    "gpus": gpus, "procs": procs, "power_metrics": True}
        n = 4
        gpus, procs = [], []
        for i in range(n):
            util = max(0, min(100, 50 + 45 * math.sin(t / 5 + i * 0.7) + random.uniform(-5, 5)))
            used = 63.62 * GiB + i * 0.004 * GiB
            gpus.append({"index": i, "name": "NVIDIA CMP 170HX", "util": round(util),
                         "mem_used": int(used), "mem_total": 64 * GiB, "temp": 33 + int(util / 8),
                         "power": round(40 + util * 1.6), "power_limit": 250, "fan": None,
                         "clock_gr": 1140, "clock_mem": 1728, "bus": "PCIe GEN 2@16x",
                         "pcie_rx": round(390 + 50 * math.sin(t + i)), "pcie_tx": round(683 - i * 100)})
            procs.append({"pid": 260683 + i, "user": "llm", "dev": i, "type": "Compute",
                          "gpu_mem": int(64508 * MiB), "cpu": round(util / 30, 1),
                          "host_mem": int((52348 + i * 10) * MiB), "command": "VLLM::Worker_TP%d" % i})
        return {"kind": "nvidia", "host": {"cpu": 6 + random.uniform(-2, 2), "mem_used": int(214 * GiB),
                                           "mem_total": int(251.5 * GiB)},
                "gpus": gpus, "procs": procs}


# ----------------------------------------------------------------------------- services

# pinned services may only point at the machine itself (no fetching other hosts through it)
LOCAL_URL_RE = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:/[\w./-]*)?$")
KNOWN_PORTS = [8000, 8001, 8002, 8003, 8080, 8081, 8188, 8880, 8881, 9090, 11434, 1234, 7860, 8096, 32400]
MINER_PORTS = [21550, 3001, 63002]     # SRBMiner-MULTI, OneZeroMiner, OneZeroMiner's HiveOS package
SKIP_PORTS = {22, 25, 53, 80, 111, 139, 443, 445, 548, 631, 2049, 3306, 5353, 5432, 5900, 6379, 9100, 9180}
if sys.platform == "darwin":
    SKIP_PORTS |= {3283, 5000, 7000, 49152}   # Apple Remote Desktop, AirPlay Receiver (5000/7000)
# home-lab apps that are never model servers: the arr stack, FlareSolverr, Profilarr, qui (TrueNAS)
SKIP_PORTS |= {5055, 6767, 6868, 7476, 7878, 8191, 8789, 8989, 9696}
SKIP_PORTS |= {int(p) for p in os.environ.get("GPUWATCH_SKIP_PORTS", "").split(",") if p.strip().isdigit()}


def _env_float(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return float(default)


RESCAN_SECONDS = max(60.0, _env_float("GPUWATCH_RESCAN_HOURS", 6) * 3600)   # full port scan interval
CHECK_SECONDS = 30      # TCP liveness check of services already found
RETRY_SECONDS = (30, 60, 120, 240, 480, 960)   # a new port that isn't a known service yet: a big model can take a while to load
REFRESH_SECONDS = 300   # re-read a known service's version / model list (one request to an endpoint it has)
DROP_AFTER = 3          # failed checks before a service is dropped until the next full scan


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A request goes to the address it was made for and nowhere else: following a redirect would send
    a pinned service's API key, or the ntfy token, to whatever host the answer names."""

    def redirect_request(self, *a, **kw):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
KIND_LABEL = {"vllm": "vLLM", "mlxserve": "mlx-serve", "llamacpp": "llama.cpp", "tensorfold": "TensorFold", "ollama": "Ollama", "openai": "OpenAI API",
              "invokeai": "InvokeAI", "comfyui": "ComfyUI", "plex": "Plex", "jellyfin": "Jellyfin", "frigate": "Frigate",
              "srbminer": "SRBMiner", "onezerominer": "OneZeroMiner", "custom": "service"}
MINERS = ("srbminer", "onezerominer")


def http_get(url, timeout=0.8, key=None, limit=4000000, want_headers=False):
    hdrs = {"User-Agent": "gpuwatch"}
    if key:
        hdrs["Authorization"] = "Bearer " + key
    try:
        with _OPENER.open(urllib.request.Request(url, headers=hdrs), timeout=timeout) as r:
            body = r.read(limit).decode("utf-8", "replace")
            return (r.status, body, dict(r.headers)) if want_headers else (r.status, body)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(20000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return (e.code, body, dict(e.headers or {})) if want_headers else (e.code, body)
    except Exception:
        return (None, "", {}) if want_headers else (None, "")


def jload(body):
    try:
        return json.loads(body)
    except Exception:
        return None


def prom_sum(text, name):
    tot = None
    n = len(name)
    for l in text.splitlines():
        if l.startswith(name) and len(l) > n and l[n] in " {":
            try:
                tot = (tot or 0.0) + float(l.rsplit(None, 1)[1])
            except (ValueError, IndexError):
                pass
    return tot


def prom_avg(text, name):
    vals = []
    n = len(name)
    for l in text.splitlines():
        if l.startswith(name) and len(l) > n and l[n] in " {":
            try:
                vals.append(float(l.rsplit(None, 1)[1]))
            except (ValueError, IndexError):
                pass
    return sum(vals) / len(vals) if vals else None


def prom_hist(text, name):
    """Cumulative histogram buckets {le: count}, summed over label sets."""
    out, pre = {}, name + "_bucket{"
    for l in text.splitlines():
        if l.startswith(pre):
            m = re.search(r'le="([^"]+)"', l)
            if not m:
                continue
            try:
                v = float(l.rsplit(None, 1)[1])
            except (ValueError, IndexError):
                continue
            le = float("inf") if m.group(1) in ("+Inf", "Inf") else float(m.group(1))
            out[le] = out.get(le, 0.0) + v
    return out


def hist_quantile(buckets, q):
    items = sorted(buckets.items())
    if not items or items[-1][1] <= 0:
        return None
    target = q * items[-1][1]
    prev_le, prev_c = 0.0, 0.0
    for le, c in items:
        if c >= target:
            if le == float("inf"):
                return prev_le
            if c == prev_c:
                return le
            return prev_le + (le - prev_le) * (target - prev_c) / (c - prev_c)
        prev_le, prev_c = le, c
    return None


def listening_ports():
    """{port: (connect_host, process_name)} for TCP listeners (process names only where visible)."""
    ports = {}

    def add(addr, proc):
        m = re.match(r"^(.*):(\d+)$", addr)
        if not m:
            return
        host, port = m.group(1), int(m.group(2))
        if host in ("*", "0.0.0.0", "[::]", "::", "", "127.0.0.1", "[::ffff:0.0.0.0]"):
            host = "127.0.0.1"
        elif host in ("[::1]", "::1"):
            host = "[::1]"
        elif ":" in host and not host.startswith("["):
            host = "[%s]" % host
        if port not in ports or (proc and not ports[port][1]):
            ports[port] = (host, proc)

    if sys.platform == "darwin":
        lsof = "/usr/sbin/lsof" if os.path.exists("/usr/sbin/lsof") else "lsof"
        for l in run([lsof, "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=15).splitlines()[1:]:
            parts = l.split()
            if len(parts) >= 9:
                add(parts[8], parts[0].replace("\\x20", " "))
        if not ports:   # fallback: netstat (no process names), e.g. "tcp4 0 0 *.8000 *.* LISTEN"
            for l in run(["/usr/sbin/netstat", "-an", "-p", "tcp"]).splitlines():
                parts = l.split()
                if len(parts) >= 6 and parts[-1] == "LISTEN":
                    loc = parts[3]
                    if "." in loc:
                        h, _, prt = loc.rpartition(".")
                        add("%s:%s" % (h, prt), "")
    else:
        ss = next((p for p in ("/usr/bin/ss", "/bin/ss", "/usr/sbin/ss") if os.path.exists(p)), None)
        if ss:
            for l in run([ss, "-ltnpH"]).splitlines():
                parts = l.split()
                if len(parts) >= 4:
                    m = re.search(r'users:\(\("([^"]+)"', l)
                    add(parts[3], m.group(1) if m else "")
        if not ports:   # fallback: the kernel's own table (no process names)
            for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
                try:
                    with open(fn) as f:
                        rows = f.read().splitlines()[1:]
                except OSError:
                    continue
                for row in rows:
                    cols = row.split()
                    if len(cols) > 3 and cols[3] == "0A":          # 0A = LISTEN
                        hexaddr, hexport = cols[1].split(":")
                        local = hexaddr.strip("0") == "" or hexaddr in ("0100007F", "00000000000000000000000001000000")
                        add(("127.0.0.1" if local else "*") + ":%d" % int(hexport, 16), "")
    return ports


def parse_miner(j):
    """The stats page of SRBMiner-MULTI or OneZeroMiner -> {kind, version, algos, miner_power, uptime}, or None.

    Neither program documents its JSON; the names are the ones other monitoring tools read. Everything is
    optional, and only the fields named here are taken: the page can also hold the wallet and pool sign-in.
    Hashrates are in H/s.
    """
    if not isinstance(j, dict):
        return None
    dicts = lambda v: [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []
    sub = lambda d, k: d[k] if isinstance(d.get(k), dict) else {}

    def val(v):
        v = num(v) if isinstance(v, str) else fnum(v)
        return v if v is not None and math.isfinite(v) and v >= 0 else None

    def total(items, key):
        vals = [v for v in (val(x.get(key)) for x in items) if v is not None]
        return round(sum(vals), 1) if vals else None
    srb = [a for a in dicts(j.get("algorithms")) if isinstance(a.get("hashrate"), dict)]
    if srb:
        algos = []
        for a in srb[:4]:
            hr = a["hashrate"]
            parts = [v for v in (val(sub(hr, k).get("total")) for k in ("gpu", "cpu")) if v is not None]
            now = sum(parts) if parts else next((v for v in (val(hr.get("now")), val(hr.get("1min"))) if v is not None), None)
            cards = [(int(m.group(1)), val(v)) for m, v in ((re.match(r"^gpu(\d{1,3})$", str(k)), v) for k, v in sub(hr, "gpu").items()) if m]
            shares, pool = sub(a, "shares"), sub(a, "pool")
            algos.append({"name": str(a.get("name") or "")[:40], "hashrate": now, "hashrate_1h": val(hr.get("1hr")),
                          "accepted": val(shares.get("accepted")), "rejected": val(shares.get("rejected")),
                          "latency_ms": val(pool.get("latency")), "pool_hashrate": None,
                          "gpus": [[i, v] for i, v in sorted(cards)[:64] if v is not None]})
        return {"kind": "srbminer", "version": str(j.get("miner_version") or "")[:20], "algos": algos,
                "miner_power": total(dicts(j.get("gpu_devices")), "asic_power"), "uptime": val(j.get("mining_time"))}
    ozm = [a for a in dicts(j.get("algos")) if "total_hashrate" in a]
    if ozm:
        ver = j.get("version")
        return {"kind": "onezerominer", "version": ver[:20] if isinstance(ver, str) else "",
                "algos": [{"name": str(a.get("name") or "")[:40], "hashrate": val(a.get("total_hashrate")), "hashrate_1h": None,
                           "accepted": val(a.get("total_accepted_shares")), "rejected": val(a.get("total_rejected_shares")),
                           "latency_ms": None, "pool_hashrate": val(a.get("pool_hashrate")), "gpus": []} for a in ozm[:4]],
                "miner_power": total(dicts(j.get("devices")), "power"), "uptime": None}
    return None


def _looks_like_api_auth(st, body, headers):
    if st != 401:
        return False
    if "bearer" in str(headers.get("WWW-Authenticate", headers.get("www-authenticate", ""))).lower():
        return True
    j = jload(body)
    return isinstance(j, dict) and any(k in j for k in ("error", "detail", "message"))


def identify(base, key=None, loose=False):
    st, body = http_get(base + "/identity")                       # Plex (no token needed)
    if st == 200 and "<MediaContainer" in body and "machineIdentifier" in body:
        m = re.search(r'<MediaContainer[^>]*\sversion="([^"]+)"', body)
        return {"kind": "plex", "version": m.group(1).split("-")[0] if m else ""}
    st, body = http_get(base + "/System/Info/Public")              # Jellyfin
    j = jload(body) if st == 200 else None
    if isinstance(j, dict) and "jellyfin" in str(j.get("ProductName", "")).lower():
        return {"kind": "jellyfin", "version": str(j.get("Version", ""))}
    st, body = http_get(base + "/api/stats")                      # Frigate (unauthenticated internal API)
    j = jload(body) if st == 200 else None
    if isinstance(j, dict) and isinstance(j.get("cameras"), dict) and "service" in j:
        st2, ver = http_get(base + "/api/version")
        return {"kind": "frigate", "version": ver.strip()[:20] if st2 == 200 else "", "cameras": len(j["cameras"])}
    st, body, hdrs = http_get(base + "/v1/models", key=key, want_headers=True, timeout=2.0)
    loading = st == 503              # llama.cpp and mlx-serve answer this while the model is loading
    if st == 200:
        j = jload(body)
        if isinstance(j, dict) and isinstance(j.get("data"), list):
            data = [m for m in j["data"] if isinstance(m, dict)]
            models = [str(m.get("id")) for m in data if m.get("id")]
            owners = {str(m.get("owned_by", "")).lower() for m in data}
            kind = "openai"
            if "vllm" in owners:
                kind = "vllm"
            elif "tensorfold" in owners:         # before the Ollama check: it answers /api/ps too
                kind = "tensorfold"
            elif "mlx-serve" in owners:          # before the /props and Ollama checks: it answers both
                kind = "mlxserve"
            elif "llamacpp" in owners:
                kind = "llamacpp"
            else:
                st2, b2 = http_get(base + "/props", key=key)
                if st2 == 200 and "default_generation_settings" in b2:
                    kind = "llamacpp"
                else:
                    st3, b3 = http_get(base + "/api/ps")
                    if st3 == 200 and '"models"' in b3:
                        kind = "ollama"
            return {"kind": kind, "models": models, "owner": next(iter(sorted(o for o in owners if o)), "")[:30]}
    elif loose and _looks_like_api_auth(st, body, hdrs):
        return {"kind": "openai", "models": [], "auth": True}
    # mining programs, told by what they answer and not by the port. Before InvokeAI and ComfyUI: a miner may give
    # its stats for any path, and those can hold a "version" and "devices" too
    st, body = http_get(base + "/", timeout=1.5)
    r = parse_miner(jload(body)) if st == 200 else None
    if r:
        return r
    st, body = http_get(base + "/api/v1/app/version")
    j = jload(body) if st == 200 else None
    if isinstance(j, dict) and "version" in j:
        return {"kind": "invokeai", "version": str(j.get("version"))}
    st, body = http_get(base + "/system_stats")
    j = jload(body) if st == 200 else None
    if isinstance(j, dict) and "devices" in j:
        return {"kind": "comfyui"}
    st, body = http_get(base + "/api/ps")
    j = jload(body) if st == 200 else None
    if isinstance(j, dict) and isinstance(j.get("models"), list):
        return {"kind": "ollama", "models": []}
    return {"kind": "loading"} if loading else None


SPEECH_WORDS = ("kokoro", "whisper", "parakeet", "tts", "stt", "asr", "voxtral", "chatterbox", "marvis", "sesame", "orpheus")


def service_label(f):
    """What to call a detected service on the dashboard."""
    label = KIND_LABEL.get(f["kind"], f["kind"])
    if f["kind"] == "openai":
        proc, owner = (f.get("proc") or "").lower(), (f.get("owner") or "").lower()
        names = [str(m).lower() for m in f.get("models") or []]
        mlx = any("mlx" in n for n in names)
        if "omlx" in proc or "omlx" in owner:
            label = "oMLX"
        elif "tensorfold" in proc or "tensorfold" in owner:
            label = "TensorFold"
        # every model, not any: an mlx-vlm server also lists a Whisper model it could load
        elif names and all(any(w in n for w in SPEECH_WORDS) for n in names):
            label = "Speech (mlx-audio)" if mlx else "Speech API"
        elif "mlx" in proc or mlx:
            label = "MLX server"
    return label


def refresh_identity(kind, base, key=None):
    """What can change about a service we already know, without a rescan: its version after an update,
    its models after a swap. One request to an endpoint that kind is known to have (so no 404 noise in
    its log). Returns the fields to update; {} when there is nothing new to learn or it did not answer."""
    if kind == "invokeai":
        st, body = http_get(base + "/api/v1/app/version")
        j = jload(body) if st == 200 else None
        return {"version": str(j["version"])} if isinstance(j, dict) and "version" in j else {}
    if kind == "plex":
        st, body = http_get(base + "/identity")
        m = re.search(r'<MediaContainer[^>]*\sversion="([^"]+)"', body) if st == 200 else None
        return {"version": m.group(1).split("-")[0]} if m else {}
    if kind == "jellyfin":
        st, body = http_get(base + "/System/Info/Public")
        j = jload(body) if st == 200 else None
        return {"version": str(j["Version"])} if isinstance(j, dict) and j.get("Version") else {}
    if kind == "frigate":
        st, body = http_get(base + "/api/version")
        return {"version": body.strip()[:20]} if st == 200 and body.strip() else {}
    if kind in ("vllm", "tensorfold", "mlxserve", "llamacpp", "openai", "ollama"):
        st, body = http_get(base + "/v1/models", key=key, timeout=2.0)
        j = jload(body) if st == 200 else None
        if isinstance(j, dict) and isinstance(j.get("data"), list):
            return {"models": [str(m.get("id")) for m in j["data"] if isinstance(m, dict) and m.get("id")], "auth": False}
    return {}


class Services:
    """Finds model/image servers on this machine and polls their load.

    A full scan (every listening port plus KNOWN_PORTS) runs once at startup and then every
    RESCAN_SECONDS. In between, every CHECK_SECONDS, the services already found get a cheap TCP
    connect (one that stops listening is dropped after DROP_AFTER failed checks) and the list of
    listening ports is compared with the last one. Only a port that was not there before is probed
    over HTTP, so a server that starts later, or comes back after it was dropped, shows up within
    CHECK_SECONDS of being ready. A new port that isn't a known service (yet) is tried again after
    RETRY_SECONDS and then left alone until the next full scan.

    A known service's version and model list are re-read (refresh_identity: one request) every
    REFRESH_SECONDS, and straight away when it comes back after not answering, so an updated or
    restarted server shows what it runs now instead of what the last full scan saw.
    """

    def __init__(self, pins=None):
        self.pins = pins or []
        self.lock = threading.Lock()
        self.found = []          # list of service dicts (with private _base/_key)
        self.fails = {}          # base -> consecutive failed TCP checks
        self.last_full = 0.0     # time the last full scan started
        self.counters = {}       # base -> (tokens, time)
        self.ttft_hist = {}      # base -> deque of (time, TTFT histogram buckets)
        self.down = {}           # base -> when it last failed to answer; its identity is re-read once it is back
        self.refreshed = {}      # base -> time its identity was last read
        self.ports = set()       # ports that were listening at the last check
        self.pending = {}        # new port -> [times probed, time of the next probe]
        self.prefill = {}        # base -> deque of (time, prompt tokens done) of the prompt being read
        threading.Thread(target=self._loop, daemon=True).start()

    def snapshot(self):
        with self.lock:
            return [{k: v for k, v in s.items() if not k.startswith("_")} for s in self.found]

    def diag(self):
        return dict(getattr(self, "_diag", {}))

    def _loop(self):
        last_check = 0.0
        while True:
            try:
                now = time.time()
                if now - self.last_full > RESCAN_SECONDS:
                    self._discover()
                elif now - last_check > CHECK_SECONDS:
                    self._check_alive()
                    self._check_new()
                    last_check = time.time()
                self._poll()
                self._refresh()
            except Exception:
                pass
            time.sleep(2)

    def _refresh(self):
        """Re-read the identity of services that just came back, or whose last read is old."""
        with self.lock:
            items = [(f["_base"], f.get("_key"), f["kind"]) for f in self.found]
        now = time.time()
        for base, key, kind in items:
            failed = self.down.get(base)
            if failed is not None and (base in self.fails or now - failed < 1.5):
                continue                      # still not answering (its last check or poll just failed)
            back = failed is not None
            if not back and now - self.refreshed.get(base, 0) < REFRESH_SECONDS:
                continue
            upd = refresh_identity(kind, base, key)
            if back and not upd and now - failed < 180:
                continue                      # up but not serving its API yet: try again on the next pass
            self.down.pop(base, None)
            self.refreshed[base] = now
            if upd:
                with self.lock:
                    for g in self.found:
                        if g["_base"] == base:
                            g.update(upd)

    def _check_alive(self):
        """TCP connect only (no HTTP) to each service already found."""
        with self.lock:
            items = [f["_base"] for f in self.found]
        dropped = set()
        for base in items:
            u = urllib.parse.urlsplit(base)
            port = u.port or (443 if u.scheme == "https" else 80)
            try:
                socket.create_connection((u.hostname, port), timeout=1).close()
                self.fails.pop(base, None)
            except OSError:
                self.down[base] = time.time()
                self.fails[base] = self.fails.get(base, 0) + 1
                if self.fails[base] >= DROP_AFTER:
                    dropped.add(base)
                    self.fails.pop(base, None)
        if dropped:
            with self.lock:
                self.ports -= {f.get("port") for f in self.found if f["_base"] in dropped}    # new again once it is back
                self.found = [f for f in self.found if f["_base"] not in dropped]

    @staticmethod
    def _open_ports():
        """listening_ports(), plus the KNOWN_PORTS that accept a connection: where the SSH user can't see
        other users' sockets (macOS), the list alone misses them."""
        ports = listening_ports()
        for port in KNOWN_PORTS + MINER_PORTS:
            if port not in ports:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
                    ports[port] = ("127.0.0.1", "")
                except OSError:
                    pass
        return {p: v for p, v in ports.items() if p not in SKIP_PORTS and (p < 49152 or p in MINER_PORTS)}

    def _pin(self, port):
        """(url, key, name) of the pin for this port, or None."""
        for pin in self.pins[:8]:
            url = str(pin.get("url", "")).rstrip("/")
            if LOCAL_URL_RE.match(url) and urllib.parse.urlsplit(url).port == port:
                return url, pin.get("key") or None, pin.get("name") or ""
        return None

    def _probe(self, item):
        port, (host, proc) = item
        base, pin = "http://%s:%d" % (host, port), self._pin(port)
        if pin:
            r = identify(pin[0], key=pin[1], loose=True)
            if r:
                r.update(port=port, proc=proc, pinned=True, name=pin[2], _base=pin[0], _key=pin[1])
        else:
            r = identify(base, loose=port in KNOWN_PORTS)
            if r:
                r.update(port=port, proc=proc, _base=base)
        return r

    def _probe_all(self, items):
        try:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=16) as ex:
                return list(ex.map(self._probe, items))
        except Exception:
            return [self._probe(i) for i in items]

    def _check_new(self):
        """Probe the ports that started listening since the last check, and the ones due for another try."""
        now, ports = time.time(), self._open_ports()
        with self.lock:
            known = {f.get("port") for f in self.found}
        for port in set(ports) - self.ports - known:
            self.pending[port] = [0, now]
        self.ports = set(ports)
        self.pending = {p: v for p, v in self.pending.items() if p in ports and p not in known}
        due = sorted(p for p, v in self.pending.items() if v[1] <= now)[:40]
        if not due:
            return
        for port, r in zip(due, self._probe_all([(p, ports[p]) for p in due])):
            if r and r["kind"] != "loading":
                self.pending.pop(port)
                self._add(r)
            else:
                self._retry(port)

    def _retry(self, port):
        n = self.pending.get(port, [0])[0]
        if n < len(RETRY_SECONDS):
            self.pending[port] = [n + 1, time.time() + RETRY_SECONDS[n]]
        else:
            self.pending.pop(port, None)

    def _add(self, f):
        """Show a service that was found between two full scans."""
        f["name"] = f.get("name") or service_label(f)
        base = f["_base"]
        self.down.pop(base, None)
        self.fails.pop(base, None)
        self.refreshed[base] = time.time()
        with self.lock:
            self.found = sorted([g for g in self.found if g["_base"] != base] + [f], key=lambda g: (g.get("port") or 0))
            self._diag = dict(self.diag(), services=len(self.found))

    def _discover(self):
        self.last_full = time.time()     # set before scanning so a failing scan is not retried every pass
        ports = self._open_ports()
        self._diag = {"listening": len(ports), "named": sum(1 for _, (h, p) in ports.items() if p)}
        self.ports, self.pending = set(ports), {}
        items = [i for i in sorted(ports.items())[:200] if not self._pin(i[0])]
        found = []
        for (port, _), r in zip(items, self._probe_all(items)):
            if r and r["kind"] == "loading":
                self._retry(port)          # still starting: don't wait for the next full scan
            elif r:
                found.append(r)
        # pinned services (from the dashboard): always shown, may carry an API key
        for pin in self.pins[:8]:
            url = str(pin.get("url", "")).rstrip("/")
            if not url or not LOCAL_URL_RE.match(url):
                continue
            key = pin.get("key") or None
            r = identify(url, key=key, loose=True)
            if not r or r["kind"] == "loading":
                r = {"kind": "custom", "models": []}
            m = re.search(r":(\d+)$", url.split("//")[-1])
            port = int(m.group(1)) if m else None
            r.update(port=port, proc="", pinned=True, name=pin.get("name") or "", _base=url, _key=key)
            found = [f for f in found if f.get("port") != port]
            found.append(r)
        for f in found:
            if not f.get("name"):
                f["name"] = service_label(f)
        found.sort(key=lambda f: (f.get("port") or 0))
        self._diag["services"] = len(found)
        self._diag["last_scan"] = int(time.time())
        self.down.clear()
        self.refreshed = {f["_base"]: self.last_full for f in found}
        with self.lock:
            old = {f["_base"]: f for f in self.found}
            for f in found:   # keep last live numbers until the next poll
                o = old.get(f["_base"])
                if o:
                    for k in ("running", "queued", "tps", "prefill_tps", "kv_cache", "ttft_p50", "ttft_p95", "loaded", "no_metrics"):
                        if k in o:
                            f.setdefault(k, o[k])
            self.found = found
            self.fails = {}

    def _prefill_rate(self, base, now, prefilling, done):
        """Prompt tok/s of the prompt being read now. The count moves a chunk of thousands of tokens at a time,
        so the rate is taken over up to 30 s."""
        q = self.prefill.setdefault(base, deque())
        if not prefilling or done is None or (q and done < q[-1][1]):
            q.clear()
        if not prefilling or done is None:
            return None if done is None else 0.0
        q.append((now, done))
        while len(q) > 2 and now - q[0][0] > 30:
            q.popleft()
        return round((q[-1][1] - q[0][1]) / (now - q[0][0]), 1) if now > q[0][0] else 0.0

    def _poll(self):
        with self.lock:
            items = list(self.found)
        now = time.time()
        for f in items:
            base, key, kind = f["_base"], f.get("_key"), f["kind"]
            upd = {}
            st = 0                # stays 0 for kinds that are not polled; None = the service did not answer
            if kind in ("vllm", "tensorfold", "mlxserve", "llamacpp"):
                st, body = http_get(base + "/metrics", key=key, timeout=1.5)
                if st == 200 and body:
                    if kind == "vllm":
                        run_, que = prom_sum(body, "vllm:num_requests_running"), prom_sum(body, "vllm:num_requests_waiting")
                        tok, ptok = prom_sum(body, "vllm:generation_tokens_total"), prom_sum(body, "vllm:prompt_tokens_total")
                        kv = prom_avg(body, "vllm:kv_cache_usage_perc")
                        if kv is None:
                            kv = prom_avg(body, "vllm:gpu_cache_usage_perc")
                        ttft = prom_hist(body, "vllm:time_to_first_token_seconds")
                    elif kind == "mlxserve":
                        # vLLM's names, but those token counters move only when a request finishes. Its own ones are live
                        # (decoded_total; older versions have only a gauge), prompt progress is handled below.
                        run_, que = prom_sum(body, "vllm:num_requests_running"), prom_sum(body, "vllm:num_requests_waiting")
                        tok = next((v for v in (prom_sum(body, n) for n in (
                            "mlx_serve:generation_tokens_decoded_total", "mlx_serve:generation_tokens_live",
                            "vllm:generation_tokens_total")) if v is not None), None)
                        ptok, kv, ttft = None, None, prom_hist(body, "vllm:time_to_first_token_seconds")
                        upd["prefill_tps"] = self._prefill_rate(base, now, prom_sum(body, "mlx_serve:requests_prefilling"),
                                                                prom_sum(body, "mlx_serve:prefill_tokens_live"))
                        upd["no_metrics"] = False
                    elif kind == "tensorfold":
                        run_, que = prom_sum(body, "tensorfold:requests_running"), prom_sum(body, "tensorfold:requests_waiting")
                        # its token counter moves only when a request finishes; the live ones are in a gauge
                        tok, ptok = prom_sum(body, "tensorfold:generation_tokens_total"), prom_sum(body, "tensorfold:prompt_tokens_total")
                        if tok is not None:
                            tok += prom_sum(body, "tensorfold:generation_tokens_running") or 0.0
                        kv = prom_avg(body, "tensorfold:kv_cache_usage_ratio")
                        ttft = prom_hist(body, "tensorfold:time_to_first_token_seconds")
                    else:
                        run_, que = prom_sum(body, "llamacpp:requests_processing"), prom_sum(body, "llamacpp:requests_deferred")
                        tok, ptok = prom_sum(body, "llamacpp:tokens_predicted_total"), prom_sum(body, "llamacpp:prompt_tokens_total")
                        kv, ttft = prom_avg(body, "llamacpp:kv_cache_usage_ratio"), {}
                    upd["running"], upd["queued"] = run_, que
                    if kv is not None:
                        upd["kv_cache"] = round(max(0.0, min(1.0, kv)), 4)
                    for field, val in (("tps", tok), ("prefill_tps", ptok)):
                        if val is None:
                            continue
                        prev = self.counters.get((base, field))
                        if prev and now > prev[1] and val >= prev[0]:
                            upd[field] = round((val - prev[0]) / (now - prev[1]), 1)
                        self.counters[(base, field)] = (val, now)
                    if kind == "tensorfold":     # newer versions measure their live speed themselves
                        st2, b2 = http_get(base + "/health", key=key, timeout=1.5)
                        j = jload(b2) if st2 == 200 else None
                        live = j.get("live") if isinstance(j, dict) else None
                        for field, name in (("tps", "decode_tokens_per_second"), ("prefill_tps", "prefill_tokens_per_second")):
                            v = fnum(live.get(name)) if isinstance(live, dict) else None
                            if v is not None:
                                upd[field] = round(v, 1)
                    if ttft:   # TTFT percentiles over the last ~60 s of requests
                        hq = self.ttft_hist.setdefault(base, deque())
                        hq.append((now, ttft))
                        while len(hq) > 1 and now - hq[0][0] > 60:
                            hq.popleft()
                        old = hq[0][1]
                        delta = {le: c - old.get(le, 0.0) for le, c in ttft.items()}
                        if max(delta.values() or [0]) > 0:
                            upd["ttft_p50"] = hist_quantile(delta, 0.5)
                            upd["ttft_p95"] = hist_quantile(delta, 0.95)
                elif kind == "mlxserve" and st == 503:     # started without --metrics
                    upd.update(no_metrics=True, running=None, queued=None, tps=None, prefill_tps=None, ttft_p50=None, ttft_p95=None)
                elif kind == "llamacpp":
                    st, body = http_get(base + "/slots", key=key)
                    j = jload(body) if st == 200 else None
                    if isinstance(j, list):
                        upd["running"] = sum(1 for x in j if isinstance(x, dict) and x.get("is_processing"))
            elif kind == "ollama":
                st, body = http_get(base + "/api/ps")
                j = jload(body) if st == 200 else None
                if isinstance(j, dict):
                    upd["loaded"] = [str(m.get("name")) for m in j.get("models", []) if isinstance(m, dict)]
            elif kind == "invokeai":
                st, body = http_get(base + "/api/v1/queue/default/status")
                j = jload(body) if st == 200 else None
                if isinstance(j, dict):
                    q = j.get("queue") or {}
                    upd["running"] = q.get("in_progress")
                    upd["queued"] = q.get("pending")
                    upd["busy"] = bool((j.get("processor") or {}).get("is_processing")) or bool(q.get("in_progress"))
            elif kind == "frigate":
                st, body = http_get(base + "/api/stats", timeout=1.5)
                j = jload(body) if st == 200 else None
                if isinstance(j, dict) and isinstance(j.get("cameras"), dict):
                    cams = j["cameras"]
                    upd["cameras"] = len(cams)
                    upd["fps"] = round(sum(float((c or {}).get("camera_fps") or 0) for c in cams.values()), 1)
            elif kind in MINERS:
                st, body = http_get(base + "/", timeout=1.5)
                r = parse_miner(jload(body)) if st == 200 else None
                # no answer: no hashrate, rather than the last one it had
                upd = r if r and r["kind"] == kind else {"algos": [], "miner_power": None}
            elif kind == "comfyui":
                st, body = http_get(base + "/queue")
                j = jload(body) if st == 200 else None
                if isinstance(j, dict):
                    upd["running"] = len(j.get("queue_running") or [])
                    upd["queued"] = len(j.get("queue_pending") or [])
            if st is None:
                self.down[base] = time.time() # stopped answering (restart, update): _refresh re-reads it when it is back
            if upd:
                with self.lock:
                    for g in self.found:
                        if g["_base"] == base:
                            g.update(upd)


def demo_services(mode):
    if mode.startswith("rig"):
        t, seed = time.time(), int(mode[3:] or 0)
        cards = [[i, round(62.1e6 + 4e5 * math.sin(t / 9 + i + seed))] for i in range(8)]
        algo = {"name": "kawpow" if seed % 4 else "qhash", "accepted": 900 + 7 * seed + int(t / 20) % 5000, "rejected": seed % 9,
                "hashrate": 0.0 if seed == 7 else float(sum(v for _, v in cards)), "hashrate_1h": None, "latency_ms": 38.0,
                "pool_hashrate": None, "gpus": [] if seed == 7 else cards}
        if seed % 4 == 0:
            algo.update(gpus=[], latency_ms=None, pool_hashrate=algo["hashrate"] * 0.98)
            return [{"kind": "onezerominer", "name": "OneZeroMiner", "port": 3001, "version": "1.8.7", "algos": [algo], "miner_power": 976.0}]
        return [{"kind": "srbminer", "name": "SRBMiner", "port": 21550, "version": "4.0.0", "algos": [algo], "miner_power": 976.0, "uptime": 86400.0}]
    if mode == "nvidia1":
        t = time.time()
        return [{"kind": "vllm", "name": "vLLM", "port": 8000, "models": ["qwen3.8-27b"], "running": 1, "queued": 0,
                 "tps": round(28 + 6 * math.sin(t / 3), 1), "prefill_tps": round(410 + 120 * math.sin(t / 5), 1),
                 "kv_cache": round(0.22 + 0.08 * math.sin(t / 9), 3), "ttft_p50": 0.21, "ttft_p95": 0.48}]
    if mode == "spark":
        return [{"kind": "tensorfold", "name": "TensorFold", "port": 8888, "models": ["qwen4-35b"], "running": 1, "queued": 0,
                 "tps": round(44 + 8 * math.sin(time.time() / 4), 1)}]
    if mode == "applemax":
        return [{"kind": "llamacpp", "name": "llama.cpp", "port": 8001, "models": ["gemma4-12b"], "running": 1},
                {"kind": "llamacpp", "name": "llama.cpp", "port": 8002, "models": ["qwen3-1.7b"], "running": 0},
                {"kind": "openai", "name": "Speech (mlx-audio)", "port": 8881, "models": ["mlx-community/Kokoro-82M-bf16", "mlx-community/parakeet-tdt-0.6b-v2"]}]
    if mode == "nas":
        return [{"kind": "jellyfin", "name": "Jellyfin", "port": 8096, "version": "10.11.2"},
                {"kind": "ollama", "name": "Ollama", "port": 11434, "models": [], "loaded": []},
                {"kind": "plex", "name": "Plex", "port": 32400, "version": "1.42.2"},
                {"kind": "frigate", "name": "Frigate", "port": 5000, "version": "0.16.2", "cameras": 4, "fps": 20.0}]
    if mode == "apple":
        return [{"kind": "mlxserve", "name": "mlx-serve", "port": 8002, "models": ["gemma4-31b"], "no_metrics": True},
                {"kind": "openai", "name": "oMLX", "port": 8000, "models": ["Qwen3.8-27B-MLX-8bit", "UI-TARS-1.5-7B-8bit"], "auth": False},
                {"kind": "openai", "name": "OpenAI API", "port": 8001, "models": ["DeepSeek-V4.1-Flash"], "proc": "python3.12"}]
    if mode == "invoke":
        return [{"kind": "invokeai", "name": "InvokeAI", "port": 9090, "version": "6.9.0", "running": 1, "queued": 2, "busy": True}]
    t = time.time()
    r = int(2 + 2 * math.sin(t / 7))
    return [{"kind": "vllm", "name": "vLLM", "port": 8000, "models": ["dsv41-flash"], "running": r, "queued": max(0, r - 3),
             "tps": round(30 + 25 * math.sin(t / 5), 1) if r else 0.0,
             "prefill_tps": round(900 + 500 * math.sin(t / 4), 1) if r else 0.0,
             "kv_cache": round(0.35 + 0.25 * math.sin(t / 11), 3), "ttft_p50": 0.62, "ttft_p95": 1.85}]


# ----------------------------------------------------------------------------- collector

def detect(interval=1.0):
    if sys.platform == "darwin":
        out = run(["sysctl", "-n", "hw.optional.arm64"]).strip()
        if out == "1":
            return Apple()
    if shutil.which("nvidia-smi"):
        return Nvidia(interval)
    return HostOnly()


# ----------------------------------------------------------------------------- hub (agentless, SSH)

def record_hist(hist, gpus, ts):
    for g in gpus or []:
        idx = g.get("index")
        if isinstance(idx, bool) or not isinstance(idx, int) or not 0 <= idx < 64:
            continue
        d = hist.setdefault(idx, deque())
        used, tot = fnum(g.get("mem_used")), fnum(g.get("mem_total"))
        d.append((ts, fnum(g.get("util")), (100.0 * used / tot) if used is not None and tot else None))
        while d and ts - d[0][0] > HISTORY_SECONDS:
            d.popleft()


def record_cpu(hist, cpu, ts):
    """The CPU's line in the short history: (time, util %, temperature C), under the key "cpu"."""
    if not isinstance(cpu, dict):
        return
    d = hist.setdefault("cpu", deque())
    d.append((ts, fnum(cpu.get("util")), fnum(cpu.get("temp"))))
    while d and ts - d[0][0] > HISTORY_SECONDS:
        d.popleft()


def hist_json(hist):
    now = time.time()
    age = lambda v: [[round(now - p[0], 2)] + list(p[1:]) for p in v]
    return {"now": now, "gpus": {str(k): age(v) for k, v in hist.items() if isinstance(k, int)},
            "cpu": age(hist.get("cpu") or [])}


class LongHist:
    """24 hours of one-minute averages for one machine, kept on disk across restarts.

    Per GPU: [time, util %, memory %, power W, temperature C (the minute's maximum)].
    Per machine: [time, GPU power W (all GPUs), tok/s (all model servers)].
    CPU: [time, util %, temperature C (the minute's maximum)].
    """

    def __init__(self, saved=None):
        self.gpus, self.node, self.cpu = {}, deque(), deque()
        self.bucket, self.acc = None, None
        saved = saved if isinstance(saved, dict) else {}
        ok = lambda p, n: isinstance(p, list) and len(p) == n and fnum(p[0]) is not None
        gp = saved.get("gpus")
        for k, pts in (gp.items() if isinstance(gp, dict) else []):
            if re.match(r"^\d{1,2}$", str(k)) and isinstance(pts, list):
                self.gpus[str(k)] = deque(p for p in pts if ok(p, 5))
        nd = saved.get("node")
        self.node = deque(p for p in (nd if isinstance(nd, list) else []) if ok(p, 3))
        cp = saved.get("cpu")
        self.cpu = deque(p for p in (cp if isinstance(cp, list) else []) if ok(p, 3))
        self._trim(time.time())

    @staticmethod
    def _acc(a, key, v):
        if v is not None:
            x = a.setdefault(key, [0.0, 0])
            x[0] += v
            x[1] += 1

    def add(self, ts, gpus, tps, cpu=None):
        b = int(ts // LONG_STEP)
        if self.bucket is not None and b != self.bucket:
            self._flush()
        self.bucket = b
        if self.acc is None:
            self.acc = {"g": {}, "n": {}}
        total, known = 0.0, False
        for g in gpus:
            idx = g.get("index")
            if isinstance(idx, bool) or not isinstance(idx, int) or not 0 <= idx < 64:
                continue
            a = self.acc["g"].setdefault(str(idx), {})
            used, tot = fnum(g.get("mem_used")), fnum(g.get("mem_total"))
            self._acc(a, "u", fnum(g.get("util")))
            self._acc(a, "m", (100.0 * used / tot) if used is not None and tot else None)
            p, t = fnum(g.get("power")), fnum(g.get("temp"))
            self._acc(a, "p", p)
            if t is not None:
                a["t"] = max(a.get("t", t), t)
            if p is not None:
                total, known = total + p, True
        self._acc(self.acc["n"], "p", total if known else None)
        self._acc(self.acc["n"], "s", tps)
        if isinstance(cpu, dict):
            c = self.acc.setdefault("c", {})
            self._acc(c, "u", fnum(cpu.get("util")))
            t = fnum(cpu.get("temp"))
            if t is not None:
                c["t"] = max(c.get("t", t), t)

    def _flush(self):
        if self.acc is None or self.bucket is None:
            return
        ts = (self.bucket + 1) * LONG_STEP
        avg = lambda a, k: round(a[k][0] / a[k][1], 1) if k in a else None
        for k, a in self.acc["g"].items():
            self.gpus.setdefault(k, deque()).append(
                [ts, avg(a, "u"), avg(a, "m"), avg(a, "p"), round(a["t"], 1) if "t" in a else None])
        n = self.acc["n"]
        self.node.append([ts, avg(n, "p"), avg(n, "s")])
        c = self.acc.get("c")
        if c:
            self.cpu.append([ts, avg(c, "u"), round(c["t"], 1) if "t" in c else None])
        self.acc = None
        self._trim(ts)

    def _trim(self, now):
        for d in list(self.gpus.values()) + [self.node, self.cpu]:
            while d and now - d[0][0] > LONG_KEEP:
                d.popleft()
        for k in [k for k, d in self.gpus.items() if not d]:
            del self.gpus[k]

    def dump(self):
        return {"gpus": {k: list(v) for k, v in self.gpus.items()}, "node": list(self.node), "cpu": list(self.cpu)}

    def to_json(self):
        now = time.time()
        age = lambda pts: [[max(0, round(now - p[0]))] + list(p[1:]) for p in pts]
        return {"step": LONG_STEP, "gpus": {k: age(v) for k, v in self.gpus.items()}, "node": age(self.node),
                "cpu": age(self.cpu)}


_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$")
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_IP6_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")


def _split_target(t):
    user = None
    if "@" in t:
        user, t = t.split("@", 1)
    port = None
    if t.startswith("["):
        host, sep, rest = t[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            return None
        port = rest[1:] or None
        if not _IP6_RE.match(host):
            return None
        host = "[%s]" % host
    else:
        if t.count(":") == 1:
            t, port = t.split(":")
        host = t
        if not _HOST_RE.match(host or ""):
            return None
    if user is not None and not _USER_RE.match(user):
        return None
    if port is not None and (not port.isdigit() or not 1 <= int(port) <= 65535):
        return None
    return user, host, port


def norm_target(t):
    """SSH target: [user@]host[:port], strictly validated (no option-like or odd characters)."""
    t = (t or "").strip()
    for pre in ("ssh://", "http://", "https://"):
        if t.startswith(pre):
            t = t[len(pre):]
    t = t.split("/")[0]
    if len(t) > 120:
        return ""
    parts = _split_target(t)
    if not parts:
        return ""
    user, host, port = parts
    return (user + "@" if user else "") + host + (":" + port if port else "")


def parse_target(t, default_user):
    parts = _split_target(t)
    if not parts:
        raise ValueError("invalid target")
    user, host, port = parts
    user = user or default_user
    if not _USER_RE.match(user):
        raise ValueError("invalid ssh user")
    return user, host.strip("[]"), port or "22"


def friendly_ssh_error(lines, got_data):
    text = " | ".join(l for l in lines if l)
    low = text.lower()
    if "permission denied" in low:
        return "SSH key not authorized on this machine (Manage machines shows the key)"
    if "host key verification failed" in low or "remote host identification has changed" in low:
        return "host key changed - if you expected that (reinstall, new hardware), use Trust new host key"
    if "python3: command not found" in low or "python3: not found" in low:
        return "python3 not found on this machine"
    if "xcode-select" in low or "no developer tools" in low:
        return "python3 needs the Xcode Command Line Tools on this Mac (xcode-select --install)"
    if "connection refused" in low:
        return "SSH connection refused (is Remote Login / sshd on?)"
    if "timed out" in low or "no route to host" in low:
        return "no response (machine off or unreachable)"
    if text:
        return text[-200:]
    return "connection closed" if got_data else "no data from remote"


DEMO_FLEET = [  # target, hostname, demo mode
    ("10.0.0.30", "gpu-rig", "nvidia4"),
    ("10.0.0.31", "vllm-node", "nvidia1"),
    ("10.0.0.32", "image-gen", "invoke"),
    ("10.0.0.33", "dgx-spark", "spark"),
    ("10.0.0.40", "mac-studio-ultra", "apple"),
    ("10.0.0.41", "mac-studio-max", "applemax"),
    ("10.0.0.10", "nas", "nas"),
]


def demo_rigs(n):
    """GPUWATCH_DEMO_RIGS=n adds n simulated mining rigs to the demo fleet: [(target, hostname, demo mode)]."""
    return [("10.9.%d.%d" % (i // 250, 1 + i % 250), "rig-%03d" % (i + 1), "rig%d" % (i + 1)) for i in range(max(0, min(1000, n)))]


class Remote:
    """One persistent SSH session that runs the collector remotely and streams JSON lines back."""

    def __init__(self, hub, target, saved=None):
        self.hub, self.target = hub, target
        self.lock = threading.Lock()
        self.snap, self.err, self.hist = None, "connecting", {}
        self.stopped, self.proc = False, None
        saved = saved if isinstance(saved, dict) else {}
        self.long = LongHist(saved.get("long"))
        self.energy_wh = fnum(saved.get("energy_wh")) or 0.0          # GPU energy since energy_since
        self.energy_since = fnum(saved.get("energy_since")) or time.time()
        # the most GPUs this machine has shown, and when it last showed that many: fewer than that is a card that
        # dropped out. After a day with fewer, that is taken as how the machine is now.
        self.gpus_max = int(fnum(saved.get("gpus_max")) or 0)
        self.gpus_full_at = fnum(saved.get("gpus_full_at")) or time.time()
        self.last_ts = 0.0
        self.update = None                 # None, "waiting", "updating", or why the last update did not happen
        self.update_at = 0.0
        threading.Thread(target=self._run, daemon=True).start()

    def can_update(self):
        """Locked, set up to accept signed updates, and older than the signed collector this hub holds."""
        s, up = self.snap, self.hub.signed
        rev = fnum(s.get("rev")) if s else None
        return bool(up and s and s.get("installed") is True and s.get("signed_updates") is True and rev is not None and rev < up["rev"])

    def start_update(self):
        """Reconnect and send the signed collector along. The machine checks it and answers (see apply_update)."""
        with self.lock:
            self.update, self.update_at = "updating", time.time()
        self.restart()

    def _update_done(self, res):
        ok = isinstance(res, dict) and fnum(res.get("rev")) is not None and not res.get("error")
        why = str((res.get("error") if isinstance(res, dict) else None) or "no reason given")[:200]
        with self.lock:
            self.update = None if ok else why
        sys.stderr.write("gpuwatch: %s: collector %s\n" % (self.target, "updated" if ok else "not updated: " + why))

    def restart(self):
        """Reconnect (e.g. after pinned services changed); the run loop starts a new session."""
        try:
            if self.proc:
                self.proc.kill()
        except Exception:
            pass

    def close(self):
        self.stopped = True
        self.restart()

    def _ingest(self, snap):
        """Take one snapshot from the machine: latest values, both histories and the energy counter."""
        now = time.time()
        memory_from_older(snap)
        snap["ts"] = now
        if self.hub.hide_args:
            for pr in snap.get("procs") if isinstance(snap.get("procs"), list) else []:
                if isinstance(pr, dict):
                    pr["command"] = program_only(pr.get("command"))
        gpus = [g for g in (snap.get("gpus") if isinstance(snap.get("gpus"), list) else []) if isinstance(g, dict)]
        svcs = [x for x in (snap.get("services") if isinstance(snap.get("services"), list) else []) if isinstance(x, dict)]
        pows = [p for p in (fnum(g.get("power")) for g in gpus) if p is not None]
        tpss = [t for t in (fnum(x.get("tps")) for x in svcs) if t is not None]
        with self.lock:
            if pows and self.last_ts:
                self.energy_wh += sum(pows) * min(now - self.last_ts, 5.0) / 3600.0
            self.last_ts = now
            self.snap, self.err = snap, None
            if len(gpus) >= self.gpus_max:
                self.gpus_max, self.gpus_full_at = len(gpus), now
            elif now - self.gpus_full_at > 86400:
                self.gpus_max, self.gpus_full_at = len(gpus), now
            cpu = snap.get("cpu") if isinstance(snap.get("cpu"), dict) else None
            record_hist(self.hist, gpus, now)
            record_cpu(self.hist, cpu, now)
            self.long.add(now, gpus, sum(tpss) if tpss else None, cpu)

    def stalled(self):
        """The session is up but the collector stopped sending (hung nvidia-smi, frozen machine...)."""
        with self.lock:
            return bool(self.snap) and not self.err and time.time() - self.last_ts > self.hub.stale_after

    def view(self):
        """(snapshot, None) or (None, error). The snapshot carries the hub's energy counter too."""
        with self.lock:
            if self.err or not self.snap:
                return None, "updating the collector" if self.update == "updating" else self.err or "connecting"
            age = time.time() - self.last_ts
            if age > self.hub.stale_after:
                return None, "stalled: no data for %d s, reconnecting" % age
            return dict(self.snap, energy_wh=round(self.energy_wh, 3), energy_since=self.energy_since,
                        gpus_expected=self.gpus_max, update=self.update, can_update=self.can_update()), None

    def dump(self):
        with self.lock:
            return {"energy_wh": round(self.energy_wh, 3), "energy_since": self.energy_since, "long": self.long.dump(),
                    "gpus_max": self.gpus_max, "gpus_full_at": self.gpus_full_at}

    def _demo(self, name, mode):
        src, new = Demo(mode), False
        while not self.stopped:
            snap = src.collect()
            if self.update == "updating" and time.time() - self.update_at > 3:
                self.update, new = None, True
            # the demo fleet shows both collector states: all locked and current, except one that is a revision behind
            snap.update(hostname=name, version=VERSION, interval=self.hub.interval, services=demo_services(mode),
                        installed=True, rev=COLLECTOR_REV - (1 if mode == "invoke" and not new else 0), signed_updates=mode != "nas")
            self._ingest(snap)
            time.sleep(self.hub.interval)

    def _run(self):
        if self.hub.demo_fleet:
            for target, name, mode in DEMO_FLEET + demo_rigs(self.hub.demo_rig_count):
                if target == self.target:
                    return self._demo(name, mode)
        backoff = 3
        while not self.stopped:
            try:
                user, host, port = parse_target(self.target, self.hub.ssh_user)
            except ValueError as e:
                with self.lock:
                    self.err = str(e)
                return
            remote_cmd = "python3 - --stream --interval %s %s" % (self.hub.interval, self.hub.remote_args)
            script = self.hub.script.replace('PINS_JSON = "[]"', "PINS_JSON = %r" % json.dumps(self.hub.pins.get(self.target, [])), 1)
            with self.lock:
                sending = self.update == "updating" and self.can_update()
            if sending:                    # one line of data after the code; only a locked collector looks for it
                script += "\nUPDATE_JSON = %r\n" % json.dumps({"code": self.hub.signed["code"], "sig": self.hub.signed["sig"]})
            cmd = ["ssh", "-F", "/dev/null", "-T", "-i", self.hub.key, "-p", port,
                   "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
                   "-o", "PreferredAuthentications=publickey", "-o", "UpdateHostKeys=no",
                   "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + self.hub.known_hosts,
                   "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
                   "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none", "-o", "Tunnel=no",
                   "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=5",
                   "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
                   "-l", user, "--", host, remote_cmd.strip()]
            errlines = deque(maxlen=6)
            got = False
            try:
                p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.hub.child_env,
                                     stderr=subprocess.PIPE, universal_newlines=True, bufsize=1)
                self.proc = p

                def drain():
                    for l in p.stderr:
                        errlines.append(l.strip()[:300])
                threading.Thread(target=drain, daemon=True).start()
                try:
                    p.stdin.write(script)
                    p.stdin.close()
                except Exception:
                    pass
                while True:
                    line = p.stdout.readline(2000000)      # bounded: a machine can't flood the hub
                    if not line:
                        break
                    if not line.endswith("\n"):
                        p.stdout.readline(2000000)         # discard the rest of an oversized line
                        continue
                    try:
                        snap = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(snap, dict):
                        continue
                    got, backoff = True, 3
                    if "update" in snap and "gpus" not in snap:
                        self._update_done(snap["update"])
                        continue
                    self._ingest(snap)
                p.wait()
                time.sleep(0.2)
                msg = friendly_ssh_error(list(errlines), got)
            except Exception as e:
                msg = str(e)
            with self.lock:
                self.err = msg
            if self.stopped:
                break
            time.sleep(backoff)
            backoff = min(30, backoff * 2)


class Hub:
    SAVE_EVERY = 300        # seconds between writes of data/history.json
    UPDATES_AT_ONCE = 8     # machines whose collector is being replaced at the same time
    UPDATE_TIMEOUT = 120    # seconds a machine gets to answer

    def __init__(self, args):
        self.args = args
        self.interval = args.interval
        self.stale_after = max(15.0, 5 * self.interval)     # no sample for this long = stalled
        data = args.state_dir or os.environ.get("GPUWATCH_DATA") or "/data"
        sshdir = os.path.join(data, "ssh")
        os.makedirs(sshdir, mode=0o700, exist_ok=True)
        self.ssh_user = args.ssh_user or os.environ.get("GPUWATCH_SSH_USER") or "root"
        self.remote_args = os.environ.get("GPUWATCH_REMOTE_ARGS", "")
        # ssh and ssh-keygen are started without the hub's settings: the login password, API token, MQTT
        # password and ntfy token are in GPUWATCH_* variables and are none of their business
        self.child_env = {k: v for k, v in os.environ.items() if not k.startswith("GPUWATCH_")}
        self.trusted_proxies = parse_nets(os.environ.get("GPUWATCH_TRUSTED_PROXY", ""))
        self.https_only = env_on("GPUWATCH_HTTPS_ONLY")     # sessions and sign-in only over HTTPS (a proxy in front)
        self.hide_args = env_on("GPUWATCH_HIDE_ARGS")       # show programs without their arguments
        self.install_codes, self.install_lock = [], threading.Lock()      # [(code, good until)]
        self.security_alerts = os.environ.get("GPUWATCH_ALERT_SECURITY", "1").strip().lower() not in ("0", "false", "no", "off")
        self.last_flood_alert = 0.0
        self.proxy_hint = set()     # proxies already mentioned in the log
        self.key = os.path.join(sshdir, "id_ed25519")
        self.known_hosts = os.path.join(sshdir, "known_hosts")
        if not os.path.exists(self.key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "gpuwatch-hub", "-f", self.key],
                           check=True, env=self.child_env)
        with open(self.key + ".pub") as f:
            self.pubkey = f.read().strip()
        with open(os.path.abspath(__file__)) as f:
            self.script = f.read()
        self.script_sha256 = hashlib.sha256(self.script.encode("utf-8")).hexdigest()
        # the dedicated-account script, handed out with this hub's key, address and checksum filled in
        self.setup_script = None
        try:
            with open(os.path.join(HERE, "scripts", "gpuwatch-account.sh")) as f:
                tpl = f.read()
            hub_ip = os.environ.get("GPUWATCH_HUB_IP", "")
            if _USER_RE.match(self.ssh_user) and re.match(r"^[0-9A-Za-z.:,/*?!-]{0,200}$", hub_ip) and re.match(r"^[A-Za-z0-9@+/=. -]+$", self.pubkey):
                self.setup_script = (tpl.replace("__ACCOUNT__", self.ssh_user).replace("__HUB_IP__", hub_ip)
                                     .replace("__PUBKEY__", self.pubkey).replace("__SHA256__", self.script_sha256)
                                     .replace("__SIGNERS__", signers_line(RELEASE_KEY).strip() if RELEASE_KEY else ""))
        except OSError:
            pass
        self.setup_sha256 = hashlib.sha256(self.setup_script.encode("utf-8")).hexdigest() if self.setup_script else ""
        self.signed = self._signed_collector()
        self.update_lock = threading.Lock()
        self.hostname = args.name or "gpuwatch-hub"
        self.hub_ip = os.environ.get("GPUWATCH_HUB_IP", "")
        self.demo_fleet = os.environ.get("GPUWATCH_DEMO_FLEET", "") not in ("", "0", "false", "no")
        self.demo_rig_count = int(_env_float("GPUWATCH_DEMO_RIGS", 0)) if self.demo_fleet else 0
        # each machine costs the hub an ssh process and two threads: see pids_limit in compose.yaml before raising this
        self.max_machines = int(min(1024, max(1, _env_float("GPUWATCH_MAX_MACHINES", 64))))
        self.auth = Auth(data)
        self.config_path = os.path.join(data, "hosts.json")
        self.history_path = os.path.join(data, "history.json")
        try:
            os.chmod(data, 0o700)
            for f in ("hosts.json", "auth.json", "sessions.json", "history.json"):
                if os.path.exists(os.path.join(data, f)):
                    os.chmod(os.path.join(data, f), 0o600)
        except OSError:
            pass
        self.saved = {}         # per machine: 24 h history and the energy counter from the last run
        try:
            with open(self.history_path) as f:
                m = json.load(f).get("machines")
            self.saved = m if isinstance(m, dict) else {}
        except Exception:
            pass
        self.remotes = {}
        self.lock = threading.Lock()
        self.pins = {}
        hosts = []
        try:
            with open(self.config_path) as f:
                cfg = json.load(f)
            hosts = cfg.get("hosts", [])
            self.pins = {k: v for k, v in (cfg.get("pins") or {}).items() if isinstance(v, list)}
        except Exception:
            hosts = (args.hosts or os.environ.get("GPUWATCH_HOSTS", "")).split(",")
            if self.demo_fleet and not any(h.strip() for h in hosts):
                hosts = [t for t, _, _ in DEMO_FLEET + demo_rigs(self.demo_rig_count)]
        self.hosts = []
        self._apply([h for h in (norm_target(x) for x in hosts) if h])
        self.saved = {}
        self.mqtt = Mqtt.from_env(self)
        self.alerts = Alerts.from_env(self)
        threading.Thread(target=self._maintain, daemon=True).start()

    def _signed_collector(self):
        """The signed collector that came with this image -> {rev, code (base64), sig}, or None. It is checked here
        only to say early that something is off; what counts is the check each machine makes."""
        try:
            with open(os.path.join(HERE, "signed", "collector.py"), "rb") as f:
                code = f.read()
            with open(os.path.join(HERE, "signed", "collector.py.sig")) as f:
                sig = f.read()
        except OSError:
            return None
        rev, bad = rev_of(code.decode("utf-8", "replace")), "RELEASE_KEY is not set"
        if RELEASE_KEY:
            d = tempfile.mkdtemp(prefix="gpuwatch-")
            try:
                with open(os.path.join(d, "signers"), "w") as f:
                    f.write(signers_line(RELEASE_KEY))
                bad = verify_signature(code, sig, os.path.join(d, "signers"))
            finally:
                shutil.rmtree(d, ignore_errors=True)
        if not bad and rev != COLLECTOR_REV:
            bad = "it is revision %s and this hub's is %d" % (rev, COLLECTOR_REV)
        if bad:
            sys.stderr.write("gpuwatch: the signed collector is not used: %s\n" % bad)
            return None
        return {"rev": rev, "code": base64.b64encode(code).decode(), "sig": sig}

    def update_collectors(self, targets):
        """Send the signed collector to these machines, a few at a time. Returns how many will be updated."""
        with self.lock:
            rs = [self.remotes[t] for t in self.hosts if t in targets and t in self.remotes]
        todo = []
        for r in rs:
            with r.lock:
                if r.can_update() and r.update not in ("waiting", "updating"):
                    r.update = "waiting"
                    todo.append(r)
        if todo:
            threading.Thread(target=self._update_all, args=(todo,), daemon=True).start()
        return len(todo)

    def _update_all(self, todo):
        with self.update_lock:                       # a second click waits for the first round
            waiting, busy = deque(todo), []
            while waiting or busy:
                for r in list(busy):
                    with r.lock:
                        if r.update == "updating" and time.time() - r.update_at > self.UPDATE_TIMEOUT:
                            r.update = "no answer from the machine; it keeps the collector it has"
                        if r.update != "updating" or r.stopped:
                            busy.remove(r)
                while waiting and len(busy) < self.UPDATES_AT_ONCE:
                    r = waiting.popleft()
                    if not r.stopped:
                        r.start_update()
                        busy.append(r)
                time.sleep(0.5)

    def _apply(self, hosts):
        with self.lock:
            for t in list(self.remotes):
                if t not in hosts:
                    self.remotes.pop(t).close()
            for t in hosts:
                if t not in self.remotes:
                    self.remotes[t] = Remote(self, t, self.saved.get(t))
            self.hosts = hosts

    def _maintain(self):
        """Reconnect machines whose collector went quiet, and save the 24 h history now and then."""
        last_save = time.time()
        while True:
            time.sleep(5)
            try:
                with self.lock:
                    remotes = list(self.remotes.values())
                for r in remotes:
                    if r.stalled():
                        r.restart()
                if time.time() - last_save >= self.SAVE_EVERY:
                    last_save = time.time()
                    self.save_state()
            except Exception as e:
                sys.stderr.write("gpuwatch: maintenance: %s\n" % e)

    def save_state(self):
        with self.lock:
            remotes = dict(self.remotes)
        try:
            write_private(self.history_path, {"v": 1, "machines": {t: r.dump() for t, r in remotes.items()}})
        except Exception as e:
            sys.stderr.write("gpuwatch: could not save %s: %s\n" % (self.history_path, e))

    def save_hosts(self, hosts, pins=None):
        clean = []
        for h in hosts:
            h = norm_target(str(h))
            if h and h not in clean:
                clean.append(h)
        self._apply(clean[:self.max_machines])
        if pins is not None:
            new = {}
            for t, lst in pins.items():
                t = norm_target(str(t))
                if t in self.hosts and isinstance(lst, list):
                    new[t] = [{"name": re.sub(r"[^\w .:+()/-]", "", str(x.get("name", "")))[:40],
                               "url": str(x.get("url", ""))[:200], "key": str(x.get("key", ""))[:300]}
                              for x in lst[:8] if isinstance(x, dict) and LOCAL_URL_RE.match(str(x.get("url", "")))]
            changed = [t for t in set(new) | set(self.pins) if new.get(t) != self.pins.get(t)]
            self.pins = {t: v for t, v in new.items() if v}
            for t in changed:
                if t in self.remotes:
                    self.remotes[t].restart()
        self.pins = {t: v for t, v in self.pins.items() if t in self.hosts}
        try:
            write_private(self.config_path, {"hosts": self.hosts, "pins": self.pins}, indent=2)
        except Exception as e:
            sys.stderr.write("gpuwatch: could not save %s: %s\n" % (self.config_path, e))
        return self.hosts

    def forget_host_key(self, target):
        """Drop a machine's pinned SSH host key so the next connection pins the new one."""
        target = norm_target(str(target or ""))
        r = self.remotes.get(target)
        if not r:
            return False
        try:
            _, host, port = parse_target(target, self.ssh_user)
        except ValueError:
            return False
        name = host if port == "22" else "[%s]:%s" % (host, port)
        subprocess.run(["ssh-keygen", "-q", "-R", name, "-f", self.known_hosts], env=self.child_env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        try:
            os.remove(self.known_hosts + ".old")
        except OSError:
            pass
        r.restart()
        return True

    def security(self, title, detail, priority=3):
        """Something worth knowing about who uses the hub: always in the log, and to the phone when alerts are on
        (GPUWATCH_ALERT_SECURITY=0 keeps these off the phone)."""
        sys.stderr.write("gpuwatch: security: %s: %s\n" % (title, detail))
        if self.alerts and self.security_alerts:
            self.alerts.notify("gpuwatch: " + title, detail, priority, ("lock",))

    def install_code(self):
        """The code the Locked install command downloads the collector with. It is good for an hour and a new
        one is made every half hour, so what ends up in a machine's shell history soon opens nothing. Kept in
        memory only."""
        now = time.time()
        with self.install_lock:
            self.install_codes = [(c, t) for c, t in self.install_codes if t > now]
            if not self.install_codes or self.install_codes[-1][1] - now < 1800:
                self.install_codes.append((secrets.token_urlsafe(18), now + 3600))
            return self.install_codes[-1][0]

    def install_code_ok(self, header):
        if not header or not header.startswith("Bearer "):
            return False
        got, now = header[7:].strip().encode(), time.time()
        with self.install_lock:
            codes = [c for c, t in self.install_codes if t > now]
        return any([hmac.compare_digest(got, c.encode()) for c in codes])

    def config(self):
        # keys are write-only: the page sees that a key is set, never the key itself
        pins = {t: [{"name": x["name"], "url": x["url"], "has_key": bool(x.get("key"))} for x in v]
                for t, v in self.pins.items()}
        return {"mode": "hub", "hosts": self.hosts, "self": self.hostname, "version": VERSION,
                "pubkey": self.pubkey, "ssh_user": self.ssh_user, "pins": pins,
                "api_token": self.auth.api_token, "hub_ip": self.hub_ip, "collector_sha256": self.script_sha256,
                "install_code": self.install_code(), "two_step": bool(self.auth.totp_secret),
                "setup_sha256": self.setup_sha256, "session_days": round(self.auth.session_days, 2),
                "collector_rev": COLLECTOR_REV, "signed_rev": self.signed["rev"] if self.signed else None,
                "signers": signers_line(RELEASE_KEY).strip() if RELEASE_KEY else "", "max_machines": self.max_machines,
                "https_only": self.https_only, "hide_args": self.hide_args,
                "mqtt": self.mqtt.status() if self.mqtt else None,
                "ntfy": self.alerts.status() if self.alerts else None}

    def snapshots(self):
        with self.lock:
            remotes = [(t, self.remotes[t]) for t in self.hosts if t in self.remotes]
        return [(t,) + r.view() for t, r in remotes]

    def fleet(self):
        """Every machine's latest snapshot (or why there is none), in the machine list's order."""
        return {"machines": [{"target": t, "snap": snap} if snap else {"target": t, "error": err or "connecting"}
                             for t, snap, err in self.snapshots()]}

    def proxy(self, target, sub):
        r = self.remotes.get(norm_target(target))
        if not r:
            return 403, {"error": "host not in saved list"}
        if sub == "history":
            with r.lock:
                return 200, hist_json(r.hist)
        if sub == "long":
            with r.lock:
                return 200, r.long.to_json()
        snap, err = r.view()
        if err:
            return (503 if err == "connecting" else 502), {"error": err}
        return 200, snap


# ----------------------------------------------------------------------------- MQTT (Home Assistant)

def _mqtt_len(n):
    out = bytearray()
    while True:
        b, n = n % 128, n // 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _mqtt_str(s):
    b = s if isinstance(s, bytes) else str(s).encode("utf-8")
    return struct.pack("!H", len(b)) + b


def mqtt_connect_packet(client_id, user=None, password=None, will_topic=None, will_msg="", keepalive=60):
    flags = 0x02                                    # clean session
    payload = _mqtt_str(client_id)
    if will_topic:
        flags |= 0x04 | 0x20                        # will, retained
        payload += _mqtt_str(will_topic) + _mqtt_str(will_msg)
    if user:
        flags |= 0x80
        payload += _mqtt_str(user)
        if password:
            flags |= 0x40
            payload += _mqtt_str(password)
    body = _mqtt_str("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive) + payload
    return b"\x10" + _mqtt_len(len(body)) + body


def mqtt_publish_packet(topic, payload, retain=False):
    body = _mqtt_str(topic) + (payload if isinstance(payload, bytes) else str(payload).encode("utf-8"))
    return bytes([0x30 | (1 if retain else 0)]) + _mqtt_len(len(body)) + body


# what Home Assistant gets per machine: (key in the state JSON, name, unit, device_class, state_class, icon)
HA_SENSORS = [
    ("gpu_util", "GPU utilization", "%", None, "measurement", "mdi:expansion-card"),
    ("gpu_util_max", "GPU utilization (busiest GPU)", "%", None, "measurement", "mdi:expansion-card"),
    ("mem_percent", "GPU memory", "%", None, "measurement", "mdi:memory"),
    ("mem_used_gb", "GPU memory used", "GiB", "data_size", "measurement", None),
    ("mem_free_gb", "GPU memory free", "GiB", "data_size", "measurement", None),
    ("power_w", "GPU power", "W", "power", "measurement", None),
    ("energy_kwh", "GPU energy", "kWh", "energy", "total_increasing", None),
    ("temp_max_c", "GPU temperature", "°C", "temperature", "measurement", None),
    ("tps", "Tokens per second", "tok/s", None, "measurement", "mdi:speedometer"),
    ("tps_per_watt", "Efficiency", "tok/s/W", None, "measurement", "mdi:leaf"),
    ("running", "Requests running", None, None, "measurement", "mdi:play-circle-outline"),
    ("queued", "Requests queued", None, None, "measurement", "mdi:tray-full"),
    ("cpu_percent", "CPU", "%", None, "measurement", "mdi:cpu-64-bit"),
    ("cpu_temp_c", "CPU temperature", "°C", "temperature", "measurement", None),
    ("load_1m", "CPU load (1 min)", None, None, "measurement", "mdi:gauge"),
    ("ram_percent", "RAM", "%", None, "measurement", "mdi:memory"),
    ("swap_used_gb", "Swap used", "GiB", "data_size", "measurement", None),
    ("mem_pressure", "Memory pressure", None, None, None, "mdi:gauge-full"),
    ("model", "Model", None, None, None, "mdi:brain"),
]


class Mqtt:
    """Publishes every machine's summary to an MQTT broker, with Home Assistant discovery.

    A deliberately small MQTT 3.1.1 client (QoS 0, publish only) so the hub stays standard-library only.
      <prefix>/status                    online / offline (last will)
      <prefix>/fleet                     fleet totals (JSON)
      <prefix>/<machine>/availability    online / offline
      <prefix>/<machine>/state           the same JSON as /api/summary/<machine>
    """

    @classmethod
    def from_env(cls, hub):
        host = os.environ.get("GPUWATCH_MQTT_HOST", "").strip()
        return cls(hub, host) if host else None

    def __init__(self, hub, host):
        env = os.environ.get
        self.hub, self.host = hub, host
        self.tls = env("GPUWATCH_MQTT_TLS", "") not in ("", "0", "false", "no")
        try:
            self.port = int(env("GPUWATCH_MQTT_PORT", "") or (8883 if self.tls else 1883))
        except ValueError:
            self.port = 8883 if self.tls else 1883
        self.user, self.password = env("GPUWATCH_MQTT_USER", "") or None, env("GPUWATCH_MQTT_PASSWORD", "") or None
        self.prefix = re.sub(r"[^\w/-]", "", env("GPUWATCH_MQTT_PREFIX", "") or "gpuwatch").strip("/") or "gpuwatch"
        disc = env("GPUWATCH_MQTT_DISCOVERY", "homeassistant")
        self.discovery = re.sub(r"[^\w/-]", "", disc).strip("/") if disc.lower() not in ("0", "off", "false", "no") else ""
        self.interval = max(2.0, _env_float("GPUWATCH_MQTT_INTERVAL", 10))
        self.sock, self.connected, self.error = None, False, "connecting"
        self.announced, self.avail = {}, {}
        threading.Thread(target=self._run, daemon=True).start()

    def status(self):
        return {"broker": "%s:%d" % (self.host, self.port), "connected": self.connected,
                "error": None if self.connected else self.error, "prefix": self.prefix,
                "discovery": self.discovery or None}

    @staticmethod
    def machine_id(target):
        return re.sub(r"[^A-Za-z0-9]+", "_", target).strip("_").lower() or "machine"

    # --- wire
    def _connect(self):
        sock = socket.create_connection((self.host, self.port), timeout=10)
        if self.tls:
            import ssl
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # said out loud, whatever this Python's default is
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        sock.settimeout(10)
        sock.sendall(mqtt_connect_packet("gpuwatch-" + secrets.token_hex(4), self.user, self.password,
                                         self.prefix + "/status", "offline", keepalive=int(self.interval * 6)))
        ack = b""
        while len(ack) < 4:
            chunk = sock.recv(4 - len(ack))
            if not chunk:
                raise OSError("broker closed the connection")
            ack += chunk
        if ack[0] != 0x20 or ack[3] != 0:
            raise OSError({4: "bad username or password", 5: "not authorized"}.get(ack[3], "connection refused (code %d)" % ack[3]))
        self.sock = sock
        self._pub(self.prefix + "/status", "online", retain=True)

    def _pub(self, topic, payload, retain=False):
        self.sock.sendall(mqtt_publish_packet(topic, payload, retain))

    def _drain(self):
        """Read and drop whatever the broker sent (ping replies); notice a closed connection."""
        while select.select([self.sock], [], [], 0)[0]:
            if not self.sock.recv(4096):
                raise OSError("broker closed the connection")

    def _run(self):
        backoff = 5
        while True:
            try:
                self._connect()
                self.connected, self.error, backoff = True, None, 5
                self.announced, self.avail = {}, {}      # the broker may have restarted: say everything again
                while True:
                    self.publish_all()
                    self.sock.sendall(b"\xc0\x00")        # ping, so a dead connection is noticed
                    time.sleep(self.interval)
                    self._drain()
            except Exception as e:
                msg = str(e) or e.__class__.__name__
                if msg != self.error:
                    sys.stderr.write("gpuwatch: MQTT %s:%d: %s\n" % (self.host, self.port, msg))
                self.connected, self.error = False, msg
            try:
                if self.sock:
                    self.sock.close()
            except Exception:
                pass
            self.sock = None
            time.sleep(backoff)
            backoff = min(300, backoff * 2)

    # --- content
    def _configs(self, mid, name, snap):
        """Home Assistant discovery messages for one machine: [(topic, config or None to remove)]."""
        base = "%s/%s" % (self.prefix, mid)
        gpus = [g for g in (snap or {}).get("gpus") or [] if isinstance(g, dict)]
        names = sorted({str(g.get("name") or "") for g in gpus} - {""})
        dev = {"identifiers": ["gpuwatch_" + mid], "name": name, "manufacturer": "gpuwatch",
               "model": (("%d× " % len(gpus)) if len(gpus) > 1 else "") + " + ".join(names) if names else "no GPU",
               "sw_version": VERSION}
        avail = [{"topic": base + "/availability"}, {"topic": self.prefix + "/status"}]
        out = []
        for key, label, unit, dclass, sclass, icon in HA_SENSORS:
            cfg = {"name": label, "unique_id": "gpuwatch_%s_%s" % (mid, key), "state_topic": base + "/state",
                   "value_template": "{{ value_json.%s }}" % key, "availability": avail, "availability_mode": "all",
                   "device": dev}
            for k, v in (("unit_of_measurement", unit), ("device_class", dclass), ("state_class", sclass), ("icon", icon)):
                if v:
                    cfg[k] = v
            out.append(("%s/sensor/gpuwatch_%s/%s/config" % (self.discovery, mid, key), cfg))
        out.append(("%s/binary_sensor/gpuwatch_%s/online/config" % (self.discovery, mid),
                    {"name": "Reporting", "unique_id": "gpuwatch_%s_online" % mid, "state_topic": base + "/availability",
                     "payload_on": "online", "payload_off": "offline", "device_class": "connectivity",
                     "availability": [{"topic": self.prefix + "/status"}], "device": dev}))
        return out

    def publish_all(self):
        snaps = self.hub.snapshots()
        seen = set()
        for target, snap, err in snaps:
            mid = self.machine_id(target)
            seen.add(mid)
            base = "%s/%s" % (self.prefix, mid)
            if snap and self.discovery:
                name = str(snap.get("hostname") or target)[:80]
                if self.announced.get(mid) != name:
                    for topic, cfg in self._configs(mid, name, snap):
                        self._pub(topic, json.dumps(cfg), retain=True)
                    self.announced[mid] = name
            state = "online" if snap else "offline"
            if self.avail.get(mid) != state:
                self._pub(base + "/availability", state, retain=True)
                self.avail[mid] = state
            if snap:
                self._pub(base + "/state", json.dumps(summary_one(target, snap, None)))
        for mid in [m for m in self.announced if m not in seen]:      # machine removed: take its entities away
            for topic, _ in self._configs(mid, "", None):
                self._pub(topic, b"", retain=True)
            self._pub("%s/%s/availability" % (self.prefix, mid), b"", retain=True)
            self.announced.pop(mid, None)
            self.avail.pop(mid, None)
        self._pub(self.prefix + "/fleet", json.dumps(summary_all(snaps)))


# ----------------------------------------------------------------------------- alerts (ntfy)

def memory_from_older(snap):
    """Collectors before revision 5 call a Linux machine critical whenever programs wait for memory, also with plenty
    of RAM available. Work out what is available from what they do send, and make that a warning, as newer ones do."""
    ho = snap.get("host")
    if not isinstance(ho, dict) or "mem_available" in ho or snap.get("kind") == "apple":
        return
    used, total = fnum(ho.get("mem_used")), fnum(ho.get("mem_total"))
    if used is None or not total or used >= total:      # all in use: the machine had no figure for it
        return
    ho["mem_available"] = max(0, total - used)
    if ho.get("mem_pressure") == "critical" and ho["mem_available"] >= MEM_LOW * total:
        ho["mem_pressure"] = "warning"


def only_slow(ho):
    """True if a machine has RAM to spare, so that memory pressure means programs wait, not that memory runs out."""
    available, total = fnum(ho.get("mem_available")), fnum(ho.get("mem_total"))
    return available is not None and bool(total) and available >= MEM_LOW * total


def memory_detail(ho):
    """The text of a memory alert: what is available, how much programs wait, and what swap is doing."""
    available, stall, swap = (fnum(ho.get(k)) for k in ("mem_available", "mem_stall", "swap_used"))
    came, went = fnum(ho.get("swap_in")), fnum(ho.get("swap_out"))
    level, out = ho.get("mem_pressure"), []
    if available is None:                       # macOS: the level is the system's own, and all there is to say
        return "Memory pressure is %s%s." % (level, ", %.1f GB of swap in use" % (swap / GiB) if swap else "")
    total = fnum(ho.get("mem_total"))
    left = ("%.0f GB" if available >= 100 * GiB else "%.1f GB") % (available / GiB)
    if total:
        left += " of %.0f GB" % (total / GiB)
    out.append(("Programs are waiting on memory, %s still available." if level == "warning" else "%s RAM available.") % left)
    if stall is not None:
        out.append("Time spent waiting: %.0f%% of the last 10 s." % stall)
    if swap or came or went:
        out.append("Swap: %.1f GB in use%s." % ((swap or 0) / GiB, "" if came is None or went is None else
                                                ", %.0f MB/s in, %.0f MB/s out" % (came, went)))
    return " ".join(out)


class Alerts:
    """Sends a push notification through ntfy when a machine needs attention, and another when it is over.

    A problem has to last a while before it counts and has to stay away a while before it is over, so a
    reboot, a short spike or a flapping value doesn't ring a phone. What happens in the same pass goes out
    as one message. Only machine names and the reading are sent, never command lines or keys.
    """

    EVERY = 5                       # seconds between passes
    CLEAR = 60                      # a problem is over after this long without it
    CRITICAL = 10                   # critical memory pressure: the system is about to stop programs
    WARNING = 120                   # memory pressure at warning level, which itself needs a bad minute (see memory_level)
    HOT = 60                        # GPU at or over the temperature limit
    LOST = 60                       # a GPU missing from the machine's report
    FAN = 60                        # a fan standing still on a hot card
    FAN_HOT = 70                    # below this a still fan is normal (cards stop their fans when idle)
    MINER = 300                     # a miner that was hashing and stands at zero, or is gone
    SHARES = 1800                   # rejected shares are judged over this long
    COOLER = 5                      # degrees under the limit before it counts as cooled down

    @classmethod
    def from_env(cls, hub):
        url = os.environ.get("GPUWATCH_NTFY_URL", "").strip()
        return cls(hub, url) if url else None

    def __init__(self, hub, url, start=True):
        env = os.environ.get
        self.hub = hub
        u = urllib.parse.urlsplit(url)
        base, _, self.topic = u.path.rstrip("/").rpartition("/")
        ok = u.scheme in ("http", "https") and u.hostname and "@" not in u.netloc and re.match(r"^[-\w]{1,64}$", self.topic)
        self.server = "%s://%s%s" % (u.scheme, u.netloc, base) if ok else None
        self.error = None if ok else "GPUWATCH_NTFY_URL must look like https://ntfy.sh/your-topic"
        self.token = env("GPUWATCH_NTFY_TOKEN", "").strip()
        click = env("GPUWATCH_NTFY_CLICK", "").strip()
        self.click = click if re.match(r"^https?://", click) else ""
        self.offline = max(30.0, _env_float("GPUWATCH_ALERT_OFFLINE_SECONDS", 120))
        self.hot = _env_float("GPUWATCH_ALERT_GPU_TEMP", 85)              # 0 = off
        self.hot_mac = _env_float("GPUWATCH_ALERT_MAC_GPU_TEMP", 100)     # Apple's chips are made to run hotter
        off = lambda name: env(name, "1").strip().lower() in ("0", "false", "no", "off")
        self.gpu_lost = not off("GPUWATCH_ALERT_GPU_LOST")                # a card that stopped reporting
        self.fan_stopped = not off("GPUWATCH_ALERT_FAN")                  # a fan at 0 % on a card that is hot
        self.miner = not off("GPUWATCH_ALERT_MINER")                      # a miner that stopped hashing
        self.reject = _env_float("GPUWATCH_ALERT_REJECTED_PERCENT", 10)   # 0 = off
        self.state, self.names = {}, {}
        self.mined, self.shares = set(), {}     # machines seen hashing; (machine, port, algorithm) -> [(time, accepted, rejected)]
        self.queue = deque(maxlen=20)     # messages that could not be sent yet
        self.retry_at, self.sent = 0.0, None
        self.opener = urllib.request.build_opener(NoRedirect)
        if self.error:
            sys.stderr.write("gpuwatch: %s\n" % self.error)
        elif start:
            threading.Thread(target=self._run, daemon=True).start()

    def status(self):
        # the topic is left out: on a public server, whoever knows it can read the alerts
        return {"server": self.server, "error": self.error, "sent": self.sent, "waiting": len(self.queue)}

    # --- sending
    def send(self, title, message, priority=3, tags=()):
        """Send one message now. Returns None, or what went wrong."""
        if not self.server:
            return self.error
        body = {"topic": self.topic, "title": title, "message": message, "priority": priority, "tags": list(tags)}
        if self.click:
            body["click"] = self.click
        headers = {"Content-Type": "application/json", "User-Agent": "gpuwatch/" + VERSION}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        try:
            with self.opener.open(urllib.request.Request(self.server + "/", json.dumps(body).encode(), headers), timeout=10):
                pass
            self.error, self.sent = None, time.time()
        except urllib.error.HTTPError as e:
            self.error = {401: "not authorized: check GPUWATCH_NTFY_TOKEN", 403: "not allowed to publish to this topic",
                          429: "too many messages, try again later"}.get(e.code, "the server answered HTTP %d" % e.code)
        except Exception as e:
            self.error = str(getattr(e, "reason", None) or e)[:200] or e.__class__.__name__
        return self.error

    def notify(self, title, message, priority=3, tags=()):
        """Queue one message that is not about a machine's state (a sign-in, a changed machine list)."""
        if self.server:
            self.queue.append((str(title)[:120], str(message)[:500], priority, tuple(tags)))

    def _flush(self, now):
        while self.queue and now >= self.retry_at:
            before = self.error
            if self.send(*self.queue[0]):
                self.retry_at = now + 60
                if self.error != before:
                    sys.stderr.write("gpuwatch: ntfy: %s\n" % self.error)
                return
            self.queue.popleft()

    # --- deciding
    def _changed(self, key, bad, good, now, hold, clear):
        """"on" when `bad` has lasted `hold` seconds, "off" when `good` has lasted `clear` after that, else None."""
        st = self.state.setdefault(key, {"on": False, "bad": None, "good": None})
        for k, v in (("bad", bad), ("good", good)):
            st[k] = (now if st[k] is None else st[k]) if v else None
        if not st["on"] and bad and now - st["bad"] >= hold:
            st["on"] = True
            return "on"
        if st["on"] and good and now - st["good"] >= clear:
            st["on"] = False
            return "off"
        return None

    def check(self, snaps, now):
        """Look at every machine once. Returns [(is a problem, title, detail, tag)] for what just changed."""
        out, seen = [], set()
        for target, snap, err in snaps:
            seen.add(target)
            if snap and snap.get("hostname"):
                self.names[target] = str(snap["hostname"])[:80]
            name = self.names.get(target, target)
            ch = self._changed((target, "offline"), not snap, bool(snap), now, self.offline, 30)
            if ch == "on":
                out.append((True, "%s is offline" % name, str(err or "no data")[:200], "red_circle"))
            elif ch == "off":
                out.append((False, "%s is back online" % name, "It is reporting again.", "white_check_mark"))
            if not snap:
                continue
            ho = snap.get("host") if isinstance(snap.get("host"), dict) else {}
            level = PRESSURE_LEVELS.get(str(ho.get("mem_pressure")))
            if level is not None:
                detail = memory_detail(ho)
                crit = self._changed((target, "critical"), level == 2, level == 0, now, self.CRITICAL, self.CLEAR)
                if crit == "on":              # the warning stage is covered by this message
                    self.state.setdefault((target, "warning"), {"on": True, "bad": None, "good": None})["on"] = True
                warn = self._changed((target, "warning"), level >= 1, level == 0, now, self.WARNING, self.CLEAR)
                if crit == "on":
                    out.append((True, "%s is almost out of memory" % name, detail + " The system may stop programs.", "rotating_light"))
                elif warn == "on":
                    self.state[(target, "warning")]["slow"] = slow = only_slow(ho)
                    out.append((True, "%s is %s" % (name, "slowed down by memory" if slow else "short of memory"), detail, "warning"))
                elif "off" in (crit, warn):
                    slow = self.state[(target, "warning")].pop("slow", False) and crit != "off"
                    out.append((False, "%s %s" % (name, "is no longer slowed down by memory" if slow else "has enough memory again"),
                                detail, "white_check_mark"))
            temps = [(fnum(g.get("temp")), g.get("index")) for g in _dicts(snap.get("gpus")) if fnum(g.get("temp")) is not None]
            hot = self.hot_mac if snap.get("kind") == "apple" else self.hot
            if temps and hot > 0:
                t, idx = max(temps, key=lambda x: x[0])
                ch = self._changed((target, "hot"), t >= hot, t <= hot - self.COOLER, now, self.HOT, self.CLEAR)
                which = "GPU %s" % idx if len(temps) > 1 else "The GPU"
                if ch == "on":
                    out.append((True, "%s: GPU at %d°C" % (name, round(t)), "%s has been at %d°C or more for a minute." % (which, round(hot)), "fire"))
                elif ch == "off":
                    out.append((False, "%s: GPU cooled down" % name, "The hottest GPU is at %d°C." % round(t), "white_check_mark"))
            gpus = _dicts(snap.get("gpus"))
            want = fnum(snap.get("gpus_expected"))
            if self.gpu_lost and want:
                ch = self._changed((target, "lost"), len(gpus) < want, len(gpus) >= want, now, self.LOST, self.CLEAR)
                if ch == "on":
                    out.append((True, "%s lost a GPU" % name, "%d of %d GPUs are reporting." % (len(gpus), want), "x"))
                elif ch == "off":
                    out.append((False, "%s has all its GPUs again" % name, "%d GPUs are reporting." % len(gpus), "white_check_mark"))
            if self.fan_stopped:
                still = [g.get("index") for g in gpus if fnum(g.get("fan")) == 0 and (fnum(g.get("temp")) or 0) >= self.FAN_HOT]
                ch = self._changed((target, "fan"), bool(still), not still, now, self.FAN, self.CLEAR)
                if ch == "on":
                    out.append((True, "%s: a GPU fan has stopped" % name, "GPU %s is at %d°C or more with its fan at 0%%." % (
                        ", ".join(str(i) for i in still[:8]), self.FAN_HOT), "warning"))
                elif ch == "off":
                    out.append((False, "%s: GPU fans are turning again" % name, "No hot card has a stopped fan.", "white_check_mark"))
            out += self._check_miners(target, name, snap, now)
        self.state = {k: v for k, v in self.state.items() if k[0] in seen}      # forget removed machines
        self.shares = {k: v for k, v in self.shares.items() if k[0] in seen}
        self.mined &= seen
        self.names = {k: v for k, v in self.names.items() if k in seen}
        return out

    def _check_miners(self, target, name, snap, now):
        out, worst = [], None
        miners = [s for s in _dicts(snap.get("services")) if s.get("kind") in MINERS]
        algos = [(s.get("port"), a) for s in miners for a in _dicts(s.get("algos"))]
        hashing = any((fnum(a.get("hashrate")) or 0) > 0 for _, a in algos)
        if hashing:
            self.mined.add(target)
        if self.miner and target in self.mined:
            ch = self._changed((target, "miner"), not hashing, hashing, now, self.MINER, self.CLEAR)
            if ch == "on":
                out.append((True, "%s stopped mining" % name, "The miner %s." % (
                    "is running but its hashrate is zero" if algos else "no longer answers"), "pick"))
            elif ch == "off":
                out.append((False, "%s is mining again" % name, "The miner reports a hashrate.", "white_check_mark"))
        if self.reject > 0:
            for port, a in algos:
                acc, rej = fnum(a.get("accepted")), fnum(a.get("rejected"))
                if acc is None or rej is None:
                    continue
                q = self.shares.setdefault((target, port, str(a.get("name"))), deque())
                if q and (acc < q[-1][1] or rej < q[-1][2]):
                    q.clear()                                 # the miner was restarted: its counters are too
                if not q or now - q[-1][0] >= 60:
                    q.append((now, acc, rej))
                while len(q) > 1 and now - q[0][0] > self.SHARES:
                    q.popleft()
                da, dr = acc - q[0][1], rej - q[0][2]
                if da + dr >= 20:                             # a few shares say nothing about a rate
                    worst = max(worst or (0, ""), (100.0 * dr / (da + dr), str(a.get("name"))))
            pct = worst[0] if worst else 0
            ch = self._changed((target, "shares"), pct >= self.reject, pct < self.reject / 2, now, 60, self.CLEAR)
            if ch == "on":
                out.append((True, "%s: many rejected shares" % name, "%d%% of the recent %s shares were rejected." % (round(pct), worst[1]), "warning"))
            elif ch == "off":
                out.append((False, "%s: shares are accepted again" % name, "Few recent shares were rejected.", "white_check_mark"))
        return out

    @staticmethod
    def message(events):
        """One pass worth of changes -> (title, message, priority, tags)."""
        bad = [e for e in events if e[0]]
        prio = 4 if bad else 3
        if len(events) == 1:
            _, title, detail, tag = events[0]
            return title, detail, prio, (tag,)
        title = "%d machine alerts" % len(bad) if len(bad) > 1 else bad[0][1] if bad else "%d alerts cleared" % len(events)
        return title, "\n".join("%s: %s" % (t, d) for _, t, d, _ in events), prio, ((bad or events)[0][3],)

    def _run(self):
        while True:
            time.sleep(self.EVERY)
            try:
                now = time.monotonic()
                events = self.check(self.hub.snapshots(), now)
                if events:
                    self.queue.append(self.message(events))
                self._flush(now)
            except Exception as e:
                sys.stderr.write("gpuwatch: alerts: %s\n" % e)


# ----------------------------------------------------------------------------- authentication

PBKDF2_ITERS = 600000       # OWASP guidance for PBKDF2-HMAC-SHA256
EXAMPLE_PASSWORDS = ("choose-a-long-passphrase",)       # what .env.example ships with: public, so never a password
WARN_BELOW_CHARS = 12


def parse_nets(text):
    """'192.168.1.5, 172.16.0.0/12' -> [ip_network, ...]; what can't be read is reported and left out."""
    nets = []
    for n, part in enumerate([x for x in re.split(r"[\s,]+", text or "") if x], 1):
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            sys.stderr.write("gpuwatch: GPUWATCH_TRUSTED_PROXY: entry %d is not an address or network and is left out\n" % n)
    return nets


def in_nets(addr, nets):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in n for n in nets)


def client_ip(peer, forwarded, trusted):
    """The address a sign-in try is counted against. The connection's own address, unless that is a reverse
    proxy named in GPUWATCH_TRUSTED_PROXY: then the last address in its X-Forwarded-For that is not a trusted
    proxy itself. The header is believed from nobody else, because anyone can send it."""
    def is_proxy(addr):
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return None
        return any(ip in n for n in trusted)
    if not trusted or not is_proxy(peer):
        return peer
    for part in reversed([x.strip() for x in (forwarded or "").split(",") if x.strip()][-8:]):
        known = is_proxy(part)
        if known is None:
            break                        # not an address: stop believing the header
        if not known:
            return str(ipaddress.ip_address(part))
    return peer


class Throttle:
    """A token bucket per key: `burst` tries at once, then one more every `every` seconds."""

    def __init__(self, burst, every, keep=2048):
        self.burst, self.every, self.keep = float(burst), float(every), keep
        self.lock = threading.Lock()
        self.buckets = {}       # key -> (tokens left, time of that count)

    def take(self, key, now=None):
        """0 if this try is allowed (and counted), else the seconds until the next one is."""
        now = time.monotonic() if now is None else now
        with self.lock:
            if key not in self.buckets and len(self.buckets) >= self.keep:
                # forget clients whose bucket has filled up again; if all are still being held back, so is a new one
                self.buckets = {k: (n, t) for k, (n, t) in self.buckets.items() if n + (now - t) / self.every < self.burst}
                if len(self.buckets) >= self.keep:
                    return int(math.ceil(self.every))
            tokens, t = self.buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + max(0.0, now - t) / self.every)
            if tokens < 1:
                self.buckets[key] = (tokens, now)
                return int(math.ceil((1 - tokens) * self.every))
            self.buckets[key] = (tokens - 1, now)
            return 0


class Auth:
    """Password login (PBKDF2 hash on disk), sessions that survive a restart, and a read-only API token."""
    SESSION_DAYS = 30           # default; GPUWATCH_SESSION_DAYS changes it (an hour to a year)

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "auth.json")
        self.sessions_path = os.path.join(data_dir, "sessions.json")
        self.lock = threading.Lock()
        # Sign-in tries are counted before the password is looked at, and refused at once when there are too
        # many: per client (5, then one every 3 s) and for everyone together (10, then one a second). Guessing
        # stays impractical, and a flood of tries can neither pile up waiting threads nor keep the CPU hashing.
        self.per_client, self.everyone = Throttle(5, 3.0), Throttle(10, 1.0)
        self.session_days = min(365.0, max(1 / 24.0, _env_float("GPUWATCH_SESSION_DAYS", self.SESSION_DAYS)))
        self.hashing = threading.BoundedSemaphore(2)
        cfg = {}
        try:
            with open(self.path) as f:
                cfg = json.load(f)
        except Exception:
            pass
        # only a hash of each session token is stored, so the file can't be used to sign in
        self.sessions = {}
        try:
            with open(self.sessions_path) as f:
                now = time.time()
                self.sessions = {k: v for k, v in json.load(f).items()
                                 if isinstance(k, str) and len(k) == 64 and fnum(v) and v > now}
        except Exception:
            pass
        env_pw = os.environ.get("GPUWATCH_PASSWORD", "")
        if env_pw in EXAMPLE_PASSWORDS:
            sys.stderr.write("gpuwatch: GPUWATCH_PASSWORD is still the example from .env.example, which anyone can "
                             "look up. It is ignored: choose your own passphrase.\n")
            if cfg.get("pw") and self._verify(env_pw, cfg["pw"]):
                cfg.pop("pw")                          # an earlier start accepted it: replaced by a generated one below
                self.sessions = {}
            env_pw = ""
        elif env_pw and len(env_pw) < WARN_BELOW_CHARS:
            sys.stderr.write("gpuwatch: GPUWATCH_PASSWORD has fewer than %d characters. A longer passphrase is "
                             "much harder to guess.\n" % WARN_BELOW_CHARS)
        if env_pw:
            if not (cfg.get("pw") and self._verify(env_pw, cfg["pw"])):
                if cfg.get("pw"):
                    self.sessions = {}                 # the password was changed: sign everyone out
                cfg["pw"] = self._hash(env_pw)
            elif self._iters(cfg["pw"]) < PBKDF2_ITERS:
                cfg["pw"] = self._hash(env_pw)         # same password, stronger hash
        elif not cfg.get("pw"):
            pw = secrets.token_urlsafe(18)
            cfg["pw"] = self._hash(pw)
            print("=" * 72, flush=True)
            print("gpuwatch: generated login password (shown once):  %s" % pw, flush=True)
            print("set GPUWATCH_PASSWORD in the compose file to choose your own", flush=True)
            print("=" * 72, flush=True)
        # optional second step: a time-based code from an authenticator app
        self.totp_secret, self.totp_last = None, 0
        raw = re.sub(r"[\s-]", "", os.environ.get("GPUWATCH_TOTP_SECRET", "")).upper()
        if raw:
            try:
                self.totp_secret = base64.b32decode(raw + "=" * (-len(raw) % 8))
                if len(self.totp_secret) < 10:
                    raise ValueError("too short")
            except Exception:
                # not signing in at all is better than signing in without the second step that was asked for
                raise SystemExit("gpuwatch: GPUWATCH_TOTP_SECRET is not a base32 secret of at least 16 characters (see the README)")
        mark = hashlib.sha256(self.totp_secret).hexdigest() if self.totp_secret else ""
        if cfg.get("totp", "") != mark:
            self.sessions = {}                         # second step added, changed or removed: sign everyone out
            cfg["totp"] = mark
        env_tok = os.environ.get("GPUWATCH_API_TOKEN", "")
        cfg["api_token"] = env_tok or cfg.get("api_token") or secrets.token_urlsafe(24)
        self.api_token = cfg["api_token"]
        self.pw = cfg["pw"]
        self.cfg = cfg
        self._save()
        self._save_sessions()

    def _save(self):
        try:
            write_private(self.path, self.cfg)
        except Exception as e:
            sys.stderr.write("gpuwatch: could not save %s: %s\n" % (self.path, e))

    def _save_sessions(self):
        try:
            write_private(self.sessions_path, self.sessions)
        except Exception as e:
            sys.stderr.write("gpuwatch: could not save %s: %s\n" % (self.sessions_path, e))

    @staticmethod
    def _sid(tok):
        return hashlib.sha256(tok.encode("utf-8", "replace")).hexdigest()

    @staticmethod
    def _hash(pw, salt=None, it=PBKDF2_ITERS):
        salt = salt or secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, it)
        return "pbkdf2_sha256$%d$%s$%s" % (it, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())

    @staticmethod
    def _iters(stored):
        try:
            return int(stored.split("$")[1])
        except Exception:
            return 0

    @staticmethod
    def _verify(pw, stored):
        try:
            algo, it, salt, dk = stored.split("$")
            if not 1 <= int(it) <= 10000000:
                return False
            calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(it))
            return hmac.compare_digest(calc, base64.b64decode(dk))
        except Exception:
            return False

    def throttled(self, client):
        """0 if this client may try a password now, else the seconds to wait. Every call that returns 0 counts as a try."""
        return self.per_client.take(str(client)) or self.everyone.take("")

    def code_ok(self, code, now=None):
        """The authenticator code, if one is asked for: this 30-second step or the one either side of it, and no
        step twice (a code seen over someone's shoulder can't be used again)."""
        if not self.totp_secret:
            return True
        code = re.sub(r"\s", "", str(code or ""))
        if not re.match(r"^\d{6}$", code):
            return False
        step = int((time.time() if now is None else now) // 30)
        with self.lock:
            for c in (step - 1, step, step + 1):
                if c > self.totp_last and hmac.compare_digest(totp(self.totp_secret, c).encode(), code.encode()):
                    self.totp_last = c
                    return True
        return False

    def login(self, pw, code=""):
        if not pw or len(pw) > 256:
            return None
        with self.hashing:                # at most two password hashes at a time
            ok = self._verify(pw, self.pw)
        if not ok or not self.code_ok(code):
            return None
        tok = secrets.token_urlsafe(32)
        with self.lock:
            if self._iters(self.pw) < PBKDF2_ITERS:       # hash made by an older version: upgrade it now
                self.pw = self.cfg["pw"] = self._hash(pw)
                self._save()
            now = time.time()
            self.sessions = {k: v for k, v in self.sessions.items() if v > now}
            self.sessions[self._sid(tok)] = now + self.session_days * 86400
            self._save_sessions()
        return tok

    def valid(self, tok):
        if not tok or len(tok) > 200:
            return False
        with self.lock:
            exp = self.sessions.get(self._sid(tok))
        return bool(exp and exp > time.time())

    def logout_all(self):
        """Sign every browser out, this one included. Returns how many sessions there were."""
        with self.lock:
            n = len(self.sessions)
            self.sessions = {}
            self._save_sessions()
        return n

    def logout(self, tok):
        if not tok or len(tok) > 200:
            return
        with self.lock:
            if self.sessions.pop(self._sid(tok), None) is not None:
                self._save_sessions()

    def token_ok(self, header):
        if not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip().encode(), self.api_token.encode())


ICON_LINKS = """<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">"""
LOGIN_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>gpuwatch · sign in</title>{{ICONS}}<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0c0e;color:#e4e4e4;
font:14px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
form{background:#141a21;border:1px solid #2a3139;border-left:4px solid #3fdc5d;border-radius:8px;padding:26px 28px;width:320px}
h1{font-size:16px;margin:0 0 16px;color:#3fdc5d}input{width:100%;box-sizing:border-box;font:inherit;color:#e4e4e4;background:#0d1013;
border:1px solid #2c333b;border-radius:4px;padding:8px}button{margin-top:12px;width:100%;font:inherit;padding:8px;background:#1d9a2c;
color:#000;border:0;border-radius:4px;cursor:pointer}.e{color:#ff5f56;margin-top:10px;font-size:12px}</style></head>
<body><form method="post" action="/login"><h1>gpuwatch</h1>
<input type="password" name="password" placeholder="password" autofocus autocomplete="current-password">{{CODE}}
<button type="submit">Sign in</button>{{ERR}}</form></body></html>"""
CODE_FIELD = ('<input style="margin-top:8px" type="text" name="code" placeholder="6-digit code" inputmode="numeric" '
              'maxlength="7" autocomplete="one-time-code">')
NEEDS_HTTPS = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>gpuwatch</title></head><body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0c0e;
color:#e4e4e4;font:14px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"><p style="max-width:420px;line-height:1.5">This address is not
encrypted, so gpuwatch does not take sign-ins here. Use its https address.</p></body></html>""".replace("</title>", "</title>" + ICON_LINKS)


def login_page(err="", code=False):
    return LOGIN_PAGE.replace("{{ERR}}", '<div class="e">%s</div>' % err if err else "").replace("{{CODE}}", CODE_FIELD if code else "").replace("{{ICONS}}", ICON_LINKS).encode()


# ----------------------------------------------------------------------------- Prometheus / Homepage

def _lbl(**kw):
    return "{" + ",".join('%s="%s"' % (k, str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " "))
                          for k, v in kw.items()) + "}"


def _dicts(v):
    return [x for x in (v if isinstance(v, list) else []) if isinstance(x, dict)]


def _efficiency(tps, watts):
    """tok/s per watt = tokens per joule (GPU power only). None unless both are known and non-zero."""
    return round(tps / watts, 3) if tps and watts and watts > 0 else None


PRESSURE_LEVELS = {"normal": 0, "warning": 1, "critical": 2}


def prometheus(snaps):
    fams, order = {}, []

    def add(name, help_, labels, v, typ="gauge"):
        v = fnum(v)
        if v is None:
            return
        if name not in fams:
            fams[name] = (help_, typ, [])
            order.append(name)
        fams[name][2].append((labels, v))

    add("build_info", "gpuwatch hub version", _lbl(version=VERSION), 1)
    for target, snap, err in snaps:
        host = (snap or {}).get("hostname") or target
        M = dict(target=target, host=host)
        add("up", "1 if the machine is reporting", _lbl(**M), 0 if snap is None else 1)
        if not snap:
            continue
        add("sample_age_seconds", "Age of the newest sample from the machine", _lbl(**M), time.time() - (fnum(snap.get("ts")) or 0))
        total_w, known_w = 0.0, False
        for gp in _dicts(snap.get("gpus")):
            L = _lbl(gpu=gp.get("index"), name=gp.get("name"), **M)
            add("gpu_utilization_percent", "GPU utilization", L, gp.get("util"))
            add("gpu_memory_used_bytes", "GPU memory used (Apple: GPU-allocated; unified-memory NVIDIA: all system memory in use)", L, gp.get("mem_used"))
            add("gpu_memory_total_bytes", "GPU memory total (Apple: wired limit; unified-memory NVIDIA: system memory)", L, gp.get("mem_total"))
            add("gpu_power_watts", "GPU power draw", L, gp.get("power"))
            add("gpu_power_limit_watts", "GPU power limit", L, gp.get("power_limit"))
            add("gpu_temperature_celsius", "GPU temperature", L, gp.get("temp"))
            add("gpu_fan_speed_percent", "GPU fan speed", L, gp.get("fan"))
            add("gpu_clock_graphics_mhz", "GPU graphics clock", L, gp.get("clock_gr"))
            add("gpu_clock_memory_mhz", "GPU memory clock", L, gp.get("clock_mem"))
            add("gpu_encoder_utilization_percent", "Video encoder utilization (NVIDIA)", L, gp.get("enc"))
            add("gpu_decoder_utilization_percent", "Video decoder utilization (NVIDIA)", L, gp.get("dec"))
            add("gpu_pcie_rx_megabytes_per_second", "PCIe receive throughput (NVIDIA)", L, gp.get("pcie_rx"))
            add("gpu_pcie_tx_megabytes_per_second", "PCIe transmit throughput (NVIDIA)", L, gp.get("pcie_tx"))
            if fnum(gp.get("power")) is not None:
                total_w, known_w = total_w + fnum(gp.get("power")), True
        for pr in _dicts(snap.get("procs"))[:64]:
            cmd = str(pr.get("command") or "").split(" ")[0].rsplit("/", 1)[-1][:60]
            add("process_gpu_memory_bytes", "GPU memory held by a process (NVIDIA)",
                _lbl(gpu=pr.get("dev"), pid=pr.get("pid"), user=pr.get("user"), command=cmd, **M), pr.get("gpu_mem"))
        ho = snap.get("host") if isinstance(snap.get("host"), dict) else {}
        add("host_cpu_percent", "Host CPU", _lbl(**M), ho.get("cpu"))
        add("host_memory_used_bytes", "Host RAM used", _lbl(**M), ho.get("mem_used"))
        add("host_memory_total_bytes", "Host RAM total", _lbl(**M), ho.get("mem_total"))
        add("host_swap_used_bytes", "Swap used", _lbl(**M), ho.get("swap_used"))
        add("host_swap_total_bytes", "Swap total (macOS grows it on demand)", _lbl(**M), ho.get("swap_total"))
        add("host_memory_pressure_level", "Memory pressure: 0 normal, 1 warning, 2 critical", _lbl(**M),
            PRESSURE_LEVELS.get(str(ho.get("mem_pressure"))))
        add("host_memory_stall_percent", "Share of the last 10 s in which some task waited for memory (Linux)", _lbl(**M), ho.get("mem_stall"))
        add("host_memory_available_bytes", "RAM that programs can still get (Linux)", _lbl(**M), ho.get("mem_available"))
        add("host_swap_in_megabytes_per_second", "Read back from swap right now (Linux)", _lbl(**M), ho.get("swap_in"))
        add("host_swap_out_megabytes_per_second", "Written to swap right now (Linux)", _lbl(**M), ho.get("swap_out"))
        cp = snap.get("cpu") if isinstance(snap.get("cpu"), dict) else {}
        add("host_cpu_temperature_celsius", "CPU package temperature (Linux)", _lbl(**M), cp.get("temp"))
        add("host_cpu_clock_mhz", "Average CPU clock across cores (Linux)", _lbl(**M), cp.get("clock"))
        add("host_cpu_threads", "Logical CPUs", _lbl(**M), cp.get("threads"))
        load = cp.get("load") if isinstance(cp.get("load"), list) else []
        for name, i in (("host_load1", 0), ("host_load5", 1), ("host_load15", 2)):
            add(name, "Load average over %s minute%s" % (("1", "5", "15")[i], "" if i == 0 else "s"), _lbl(**M),
                load[i] if len(load) > i else None)
        per = cp.get("per_core") if isinstance(cp.get("per_core"), list) else []
        for i, v in enumerate(per[:1024]):
            add("host_cpu_core_utilization_percent", "Utilization of one logical CPU (Linux)", _lbl(core=i, **M), v)
        tps_all = 0.0
        for sv in _dicts(snap.get("services")):
            models = sv.get("models") if isinstance(sv.get("models"), list) else []
            L = _lbl(service=sv.get("name"), kind=sv.get("kind"), port=sv.get("port"), model=(models or [""])[0], **M)
            add("service_requests_running", "Requests running in a detected model server", L, sv.get("running"))
            add("service_requests_queued", "Requests waiting in a detected model server", L, sv.get("queued"))
            add("service_tokens_per_second", "Generation tokens per second", L, sv.get("tps"))
            add("service_prefill_tokens_per_second", "Prompt (prefill) tokens per second", L, sv.get("prefill_tps"))
            add("service_kv_cache_usage_ratio", "KV cache usage (0-1)", L, sv.get("kv_cache"))
            add("service_ttft_p50_seconds", "Time to first token, median over the last minute", L, sv.get("ttft_p50"))
            add("service_ttft_p95_seconds", "Time to first token, 95th percentile over the last minute", L, sv.get("ttft_p95"))
            add("service_camera_fps", "Frames per second across all cameras (Frigate)", L, sv.get("fps"))
            add("service_cameras", "Cameras (Frigate)", L, sv.get("cameras"))
            for a in _dicts(sv.get("algos"))[:4]:
                AL = _lbl(service=sv.get("name"), port=sv.get("port"), algorithm=a.get("name"), **M)
                add("miner_hashrate", "Hashrate the mining program reports, in hashes per second", AL, a.get("hashrate"))
                add("miner_pool_hashrate", "Hashrate worked out from accepted shares (OneZeroMiner)", AL, a.get("pool_hashrate"))
                add("miner_shares_accepted_total", "Shares accepted since the miner started", AL, a.get("accepted"), "counter")
                add("miner_shares_rejected_total", "Shares rejected since the miner started", AL, a.get("rejected"), "counter")
            if isinstance(sv.get("loaded"), list):
                add("service_models_loaded", "Models currently loaded (Ollama)", L, len(sv["loaded"]))
            tps_all += fnum(sv.get("tps")) or 0.0
        add("energy_watt_hours_total", "GPU energy used since the hub started counting", _lbl(**M), snap.get("energy_wh"), "counter")
        add("tokens_per_joule", "Generation tokens per joule of GPU energy (tok/s per watt)", _lbl(**M),
            _efficiency(tps_all, total_w if known_w else None))
    lines = []
    for name in order:
        help_, typ, rows = fams[name]
        lines.append("# HELP gpuwatch_%s %s" % (name, help_))
        lines.append("# TYPE gpuwatch_%s %s" % (name, typ))
        lines.extend("gpuwatch_%s%s %s" % (name, labels, v) for labels, v in rows)
    return ("\n".join(lines) + "\n").encode()


def mining(svcs):
    """{algorithm: {hashrate, accepted, rejected}} over a machine's miners; {} when it runs none."""
    out = {}
    for a in (a for s in svcs for a in _dicts(s.get("algos"))[:4]):
        d = out.setdefault(str(a.get("name")), {"hashrate": 0.0, "accepted": 0, "rejected": 0})
        d["hashrate"] += fnum(a.get("hashrate")) or 0.0
        for k in ("accepted", "rejected"):
            d[k] += int(fnum(a.get(k)) or 0)
    return out


def summary_one(target, snap, err):
    if not snap:
        return {"target": target, "status": "offline", "error": err}
    gpus = _dicts(snap.get("gpus"))
    nums = lambda key: [v for v in (fnum(x.get(key)) for x in gpus) if v is not None]
    used, tot = sum(nums("mem_used")), sum(nums("mem_total"))
    utils, pows, temps = nums("util"), nums("power"), nums("temp")
    svcs = _dicts(snap.get("services"))
    first = svcs[0] if svcs else {}
    models = first.get("models") if isinstance(first.get("models"), list) else []
    ssum = lambda key: sum(fnum(x.get(key)) or 0 for x in svcs)
    ho = snap.get("host") if isinstance(snap.get("host"), dict) else {}
    hm, hmt, swap = fnum(ho.get("mem_used")), fnum(ho.get("mem_total")), fnum(ho.get("swap_used"))
    avail = fnum(ho.get("mem_available"))
    cp = snap.get("cpu") if isinstance(snap.get("cpu"), dict) else {}
    load = cp.get("load") if isinstance(cp.get("load"), list) and cp.get("load") else [None]
    rnd = lambda v, n=0: (round(v, n) if n else round(v)) if v is not None else None
    tps = round(ssum("tps"), 1)
    wh = fnum(snap.get("energy_wh"))
    return {
        "target": target, "name": snap.get("hostname"), "status": "online", "gpus": len(gpus),
        "gpus_missing": max(0, int(fnum(snap.get("gpus_expected")) or 0) - len(gpus)),
        "gpu_util": round(sum(utils) / len(utils)) if utils else None,
        "gpu_util_max": round(max(utils)) if utils else None,
        "mem_used_gb": round(used / GiB, 1), "mem_total_gb": round(tot / GiB, 1),
        "mem_free_gb": round(max(0, tot - used) / GiB, 1), "mem_percent": round(100.0 * used / tot) if tot else None,
        "power_w": round(sum(pows)) if pows else None, "temp_max_c": round(max(temps)) if temps else None,
        "energy_kwh": round(wh / 1000.0, 3) if wh is not None else None,
        "cpu_percent": round(fnum(ho.get("cpu"))) if fnum(ho.get("cpu")) is not None else None,
        "ram_percent": round(100.0 * hm / hmt) if hm is not None and hmt else None,
        "swap_used_gb": round(swap / GiB, 1) if swap is not None else None,
        "mem_pressure": ho.get("mem_pressure") if str(ho.get("mem_pressure")) in PRESSURE_LEVELS else None,
        "ram_available_gb": round(avail / GiB, 1) if avail is not None else None, "mem_stall_percent": rnd(fnum(ho.get("mem_stall")), 1),
        "swap_in_mb_per_s": rnd(fnum(ho.get("swap_in")), 1), "swap_out_mb_per_s": rnd(fnum(ho.get("swap_out")), 1),
        "cpu_temp_c": rnd(fnum(cp.get("temp"))), "cpu_clock_mhz": rnd(fnum(cp.get("clock"))),
        "load_1m": rnd(fnum(load[0]), 2),
        "service": first.get("name"), "model": (models or [None])[0],
        "running": ssum("running"), "queued": ssum("queued"),
        "tps": tps, "tps_per_watt": _efficiency(tps, sum(pows) if pows else None),
        "mining": mining(svcs),
    }


def summary_all(snaps):
    each = [summary_one(*x) for x in snaps]
    on = [x for x in each if x["status"] == "online"]
    used = sum(x["mem_used_gb"] for x in on)
    tot = sum(x["mem_total_gb"] for x in on)
    power = sum(x["power_w"] or 0 for x in on)
    tps = round(sum(x["tps"] for x in on), 1)
    coins = {}
    for x in on:                       # per algorithm: hashrates of different ones can't be added up
        for algo, d in x["mining"].items():
            t = coins.setdefault(algo, {"hashrate": 0.0, "accepted": 0, "rejected": 0})
            for k in t:
                t[k] += d[k]
    return {"machines": len(each), "online": len(on), "gpus": sum(x["gpus"] for x in on),
            "mem_used_gb": round(used, 1), "mem_total_gb": round(tot, 1), "mem_free_gb": round(tot - used, 1),
            "power_w": power, "energy_kwh": round(sum(x["energy_kwh"] or 0 for x in on), 3),
            "running": sum(x["running"] for x in on), "queued": sum(x["queued"] for x in on),
            "tps": tps, "tps_per_watt": _efficiency(tps, power), "mining": coins}


# ----------------------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    hub = None
    server_version = "gpuwatch"     # no version numbers (ours or Python's) for someone who has not signed in

    def version_string(self):
        return self.server_version
    timeout = 20            # seconds a client may take to send its request: a slow one can't hold a thread

    def log_message(self, *a):
        pass

    CSP = ("default-src 'none'; script-src %s; style-src 'unsafe-inline'; img-src 'self' data:; "
           "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    _script_hash = None

    @classmethod
    def script_src(cls):
        """Only the dashboard's own inline script may run: CSP pins its SHA-256 (no 'unsafe-inline')."""
        if cls._script_hash is None:
            try:
                with open(os.path.join(HERE, "dashboard.html"), encoding="utf-8") as f:
                    html = f.read()
                # the page is our own file with plain <script> ... </script> blocks: cut them out by position
                blocks = [part.split("</script>", 1)[0] for part in html.split("<script>")[1:] if "</script>" in part]
                hashes = ["'sha256-%s'" % base64.b64encode(hashlib.sha256(m.encode("utf-8")).digest()).decode() for m in blocks]
                cls._script_hash = " ".join(hashes) or "'none'"
            except OSError:
                cls._script_hash = "'none'"
        return cls._script_hash

    # the tab icon, for the sign-in page too: the only files served without a session, by exact name
    ICONS = {"/favicon.svg": ("favicon.svg", "image/svg+xml"), "/favicon.ico": ("favicon.ico", "image/x-icon"),
             "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png")}

    def _send(self, code, body, ctype="application/json", headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        squeeze = (len(data) > 4096 and "gzip" in self.headers.get("Accept-Encoding", "")
                   and ctype.split(";")[0] in ("application/json", "text/plain", "text/html"))
        if squeeze:                              # a big fleet's snapshots shrink to about a tenth
            data = gzip.compress(data, 5)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "public, max-age=86400" if code == 200 and ctype in [t for _, t in self.ICONS.values()] else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if squeeze:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy", self.CSP % self.script_src())
        if self._https():
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _path(self):
        return urllib.parse.unquote(self.path.split("?")[0])

    def _https(self):
        return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _plain(self):
        """True where GPUWATCH_HTTPS_ONLY forbids a session: the request did not come through HTTPS. With
        GPUWATCH_TRUSTED_PROXY set, only that proxy is believed about it."""
        a = self.hub
        if not a.https_only:
            return False
        if a.trusted_proxies and not in_nets(self.client_address[0], a.trusted_proxies):
            return True                      # not from the proxy: whatever its headers say
        return not self._https()

    def _cookie(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "gw_session":
                return v
        return ""

    def _authed(self):
        return not self._plain() and self.hub.auth.valid(self._cookie())

    def _same_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True                      # not sent by browsers for same-origin GET; POSTs also need X-Gpuwatch
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").split(",")[0].strip()
        return urllib.parse.urlsplit(origin).netloc == host

    def _length(self, limit):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return min(max(n, 0), limit)

    def _json_body(self, limit=65536):
        body = json.loads(self.rfile.read(self._length(limit)) or b"{}")
        if not isinstance(body, dict):
            raise ValueError("expected a JSON object")
        return body

    def do_OPTIONS(self):
        self._send(405, {"error": "method not allowed"})

    def do_GET(self):
        path = self._path()
        a = self.hub
        if path == "/healthz":
            self._send(200, {"ok": True})
            return
        if path in self.ICONS:
            name, ctype = self.ICONS[path]      # the file's name comes from the table, never from the request
            try:
                with open(os.path.join(HERE, "icons", name), "rb") as f:
                    self._send(200, f.read(), ctype)
            except OSError:
                self._send(404, {"error": "not found"})
            return
        if path == "/login":
            two = bool(a.auth.totp_secret)
            if self._plain():
                self._send(200, NEEDS_HTTPS.encode(), "text/html; charset=utf-8")
            else:
                self._send(200, login_page(("Wrong password or code" if two else "Wrong password") if "e=1" in self.path else "", two),
                           "text/html; charset=utf-8")
            return
        # read-only machine endpoints: API token (Prometheus / Homepage) or a signed-in session
        if path in ("/collector.py", "/setup.sh"):   # a signed-in browser, or the short-lived code in the install command
            if not (a.install_code_ok(self.headers.get("Authorization", "")) or self._authed()):
                self._send(401, {"error": "unauthorized"}, headers={"WWW-Authenticate": "Bearer"})
                return
        elif path == "/metrics" or path.startswith("/api/summary"):
            if not (a.auth.token_ok(self.headers.get("Authorization", "")) or self._authed()):
                self._send(401, {"error": "unauthorized"}, headers={"WWW-Authenticate": "Bearer"})
                return
        elif not self._authed():
            if path in ("/", "/index.html"):
                self._send(303, b"", "text/plain", {"Location": "/login"})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        if path in ("/", "/index.html"):
            try:
                with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except OSError:
                self._send(404, {"error": "dashboard.html not found next to gpuwatch.py"})
        elif path == "/config":
            self._send(200, a.config())
        elif path == "/fleet":
            self._send(200, a.fleet())
        elif path.startswith("/proxy/"):
            target, _, sub = path[len("/proxy/"):].rpartition("/")
            if sub not in ("stats", "history", "long"):
                self._send(404, {"error": "unknown endpoint"})
                return
            self._send(*a.proxy(target, sub))
        elif path == "/metrics":
            self._send(200, prometheus(a.snapshots()), "text/plain; version=0.0.4")
        elif path == "/collector.py":
            self._send(200, a.script.encode("utf-8"), "text/x-python; charset=utf-8")
        elif path == "/setup.sh":
            if a.setup_script:
                self._send(200, a.setup_script.encode("utf-8"), "text/x-shellscript; charset=utf-8")
            else:
                self._send(404, {"error": "the account script is not part of this install"})
        elif path == "/api/summary":
            self._send(200, summary_all(a.snapshots()))
        elif path.startswith("/api/summary/"):
            want = path[len("/api/summary/"):]
            for t, snap, err in a.snapshots():
                if t == want or norm_target(want) == t or str((snap or {}).get("hostname") or "").lower() == want.lower():
                    self._send(200, summary_one(t, snap, err))
                    return
            self._send(404, {"error": "unknown machine"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self._path()
        a = self.hub
        if path == "/login":
            form = urllib.parse.parse_qs(self.rfile.read(self._length(4096)).decode("utf-8", "replace"))
            if not self._same_origin():
                self._send(403, {"error": "bad origin"})
                return
            if self._plain():
                self._send(403, NEEDS_HTTPS.encode(), "text/html; charset=utf-8")
                return
            peer, fwd = self.client_address[0], self.headers.get("X-Forwarded-For")
            who = client_ip(peer, fwd, a.trusted_proxies)
            if fwd and who == peer and peer not in a.proxy_hint and len(a.proxy_hint) < 4:
                a.proxy_hint.add(peer)
                sys.stderr.write("gpuwatch: sign-ins arrive through a proxy at %s, so all visitors share one sign-in limit. "
                                 "If that is your reverse proxy, set GPUWATCH_TRUSTED_PROXY=%s to count each visitor.\n" % (peer, peer))
            wait = a.auth.throttled(who)
            if wait:
                if time.time() - a.last_flood_alert > 600:          # at most one message every ten minutes
                    a.last_flood_alert = time.time()
                    a.security("too many sign-in attempts", "Sign-in tries are being refused (latest from %s)." % who, 4)
                self._send(429, login_page("Too many sign-in attempts. Try again in %d seconds." % wait, bool(a.auth.totp_secret)),
                           "text/html; charset=utf-8", {"Retry-After": str(wait)})
                return
            tok = a.auth.login((form.get("password") or [""])[0], (form.get("code") or [""])[0])
            if not tok:
                self._send(303, b"", "text/plain", {"Location": "/login?e=1"})
                return
            a.security("new sign-in", "Someone signed in from %s." % who)
            cookie = "gw_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s" % (
                tok, int(a.auth.session_days * 86400), "; Secure" if self._https() or a.https_only else "")
            self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": cookie})
            return
        if path == "/logout":
            if self.headers.get("X-Gpuwatch") == "1" and self._same_origin():
                a.auth.logout(self._cookie())
            self._send(200, {"ok": True},
                       headers={"Set-Cookie": "gw_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            return
        if path not in ("/config", "/hostkey", "/ntfy-test", "/logout-all", "/update"):
            self._send(404, {"error": "not found"})
            return
        # changes need: a valid session, our custom header (forces CORS preflight, which we never allow) and same origin
        if not self._authed() or self.headers.get("X-Gpuwatch") != "1" or not self._same_origin():
            self._send(403, {"error": "forbidden"})
            return
        if path == "/logout-all":
            n = a.auth.logout_all()
            a.security("everyone signed out", "Sign out everywhere was used: %d session%s ended." % (n, "" if n == 1 else "s"))
            self._send(200, {"ok": True, "ended": n},
                       headers={"Set-Cookie": "gw_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            return
        if path == "/ntfy-test":
            err = a.alerts.send("gpuwatch test", "Alerts from gpuwatch will arrive here.", 3, ("bell",)) if a.alerts else "GPUWATCH_NTFY_URL is not set"
            self._send(200, {"ok": not err, "error": err})
            return
        try:
            body = self._json_body()
            if path == "/update":
                want = body.get("targets")
                if not isinstance(want, list):
                    raise ValueError("targets must be a list")
                n = a.update_collectors({norm_target(str(t)) for t in want[:1024]})
                if n:
                    a.security("collector update started", "The signed collector is being sent to %d machine%s." % (n, "" if n == 1 else "s"))
                self._send(200, {"ok": True, "started": n})
                return
            if path == "/hostkey":
                if not a.forget_host_key(body.get("target")):
                    self._send(404, {"error": "unknown machine"})
                    return
                a.security("new host key trusted", "The pinned SSH host key of %s was dropped; the next one it shows is trusted." % norm_target(str(body.get("target"))), 4)
                self._send(200, {"ok": True})
                return
            hosts = body.get("hosts")
            pins = body.get("pins")
            if not isinstance(hosts, list):
                raise ValueError("hosts must be a list")
            if pins is not None and not isinstance(pins, dict):
                raise ValueError("pins must be an object")
        except Exception as e:
            self._send(400, {"error": str(e)})
            return
        if pins is not None:
            # a pin sent without a key keeps the key already saved for that URL
            for t, lst in pins.items():
                old = {x["url"]: x.get("key", "") for x in a.pins.get(norm_target(str(t)), [])}
                for x in lst if isinstance(lst, list) else []:
                    if isinstance(x, dict) and not x.get("key"):
                        x["key"] = old.get(str(x.get("url", "")), "")
        before, pins_before = list(a.hosts), json.dumps(a.pins, sort_keys=True)
        a.save_hosts(hosts, pins)
        added, removed = [h for h in a.hosts if h not in before], [h for h in before if h not in a.hosts]
        if added or removed:
            a.security("machine list changed", "; ".join(x for x in (
                "added " + ", ".join(added[:8]) if added else "", "removed " + ", ".join(removed[:8]) if removed else "") if x) + ".")
        if json.dumps(a.pins, sort_keys=True) != pins_before:
            a.security("pinned services changed", "The pinned services (addresses the collectors query, with their API keys) were edited.")
        self._send(200, a.config())


class Server(ThreadingHTTPServer):
    """The web server, with a ceiling on the requests it works on at once (in all, and per client address).
    One more than that is closed straight away instead of getting a thread, so a client that opens connections
    and leaves them hanging can't use up the container's process limit, which the SSH sessions need too."""
    daemon_threads = True
    MAX, MAX_PER_CLIENT = 128, 48

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._busy, self._busy_total, self._busy_lock = {}, 0, threading.Lock()

    def _done(self, ip):
        with self._busy_lock:
            self._busy_total -= 1
            if self._busy.get(ip, 0) <= 1:
                self._busy.pop(ip, None)
            else:
                self._busy[ip] -= 1

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self._busy_lock:
            full = self._busy_total >= self.MAX or self._busy.get(ip, 0) >= self.MAX_PER_CLIENT
            if not full:
                self._busy_total += 1
                self._busy[ip] = self._busy.get(ip, 0) + 1
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._done(ip)                 # no thread was started for it
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._done(client_address[0])


def verify_signature(code, sig, signers):
    """None when `sig` is a good signature of `code` (bytes) by a key in the file `signers`, else what is wrong.
    ssh-keygen does the checking (OpenSSH 8.1 or newer); Python's standard library has no public-key signatures."""
    tool = shutil.which("ssh-keygen") or next((p for p in ("/usr/bin/ssh-keygen", "/usr/local/bin/ssh-keygen") if os.path.exists(p)), None)
    if not tool:
        return "ssh-keygen is not installed here"
    d = tempfile.mkdtemp(prefix="gpuwatch-")
    try:
        path = os.path.join(d, "sig")
        with open(path, "w") as f:
            f.write(sig)
        r = subprocess.run([tool, "-Y", "verify", "-f", signers, "-I", "gpuwatch", "-n", SIGN_NAMESPACE, "-s", path],
                           input=code, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        if r.returncode == 0:
            return None
        out = r.stdout.decode("utf-8", "replace").strip().splitlines()
        return "the signature was not accepted" + (" (%s)" % out[-1][:120] if out else "")
    except Exception as e:
        return "the signature could not be checked (%s)" % str(e)[:120]
    finally:
        shutil.rmtree(d, ignore_errors=True)


def signers_line(pubkey):
    """An ssh-keygen "allowed signers" line for one public key: it counts for gpuwatch's collector and nothing else."""
    return 'gpuwatch namespaces="%s" %s\n' % (SIGN_NAMESPACE, " ".join(pubkey.split()[:2]))


def rev_of(code):
    m = re.search(r"^COLLECTOR_REV = (\d+)$", code, re.M)
    return int(m.group(1)) if m else None


def update_from(text):
    """The signed collector in what the hub sent -> (code, signature), or None. Read as data; nothing is run."""
    m = re.search(r"^UPDATE_JSON = (.+)$", text or "", re.M)
    if not m:
        return None
    try:
        j = json.loads(ast.literal_eval(m.group(1).strip()))
        return base64.b64decode(j["code"], validate=True), str(j["sig"])
    except Exception:
        return b"", ""


def try_collector(path, rev):
    """Start the new collector the way the hub does and wait for its first line. None if that works."""
    p = subprocess.Popen([sys.executable, path, "--stream", "--installed", "--interval", "1"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    timer = threading.Timer(30, p.kill)
    timer.start()
    try:
        j = json.loads(p.stdout.readline(2000000) or b"null")
        ok = isinstance(j, dict) and j.get("installed") is True and j.get("rev") == rev and j.get("kind") != "error"
    except ValueError:
        ok = False
    finally:
        timer.cancel()
        try:
            os.killpg(p.pid, signal.SIGKILL)          # with the nvidia-smi processes it started
        except OSError:
            pass
        p.stdout.close()
        p.wait()
    return None if ok else "the new collector did not work on this machine"


def apply_update(code, sig, me, signers):
    """On a locked machine: replace the installed collector `me` with `code`, if this machine accepts that.
    Everything is decided here and not by the hub: the key is the one kept on this machine, and the revision is read
    from the signed code itself, so an older signed release can't be brought back. Returns (new revision, None) or
    (None, why not)."""
    if not os.path.isfile(signers):
        return None, "this machine does not accept updates from the hub"
    if not code or len(code) > 4000000 or len(sig) > 8000:
        return None, "the update is damaged"
    bad = verify_signature(code, sig, signers)
    if bad:
        return None, bad
    rev = rev_of(code.decode("utf-8", "replace"))
    if rev is None or rev <= COLLECTOR_REV:
        return None, "it is not newer than the collector already here"
    new = me + ".new"
    try:
        if os.path.lexists(new):
            os.remove(new)
        with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(code)
        bad = try_collector(new, rev)
        if bad:
            return None, bad
        shutil.copyfile(me, me + ".old")              # to go back by hand, should that ever be needed
        os.chmod(me + ".old", 0o600)
        os.replace(new, me)
        return rev, None
    except OSError as e:
        return None, "could not write the collector (%s)" % (e.strerror or e)
    finally:
        try:
            os.remove(new)
        except OSError:
            pass


def pins_from(text):
    """The pinned services in what the hub sent, read as data. Nothing in `text` is ever run."""
    m = re.search(r"^PINS_JSON = (.+)$", text or "", re.M)
    try:
        pins = json.loads(ast.literal_eval(m.group(1).strip()))       # literal_eval only reads a quoted string
    except Exception:
        return []
    return [p for p in pins if isinstance(p, dict)][:8] if isinstance(pins, list) else []


def stream(args):
    """Remote side of hub mode: print one JSON snapshot per line until the pipe closes."""
    demo = args.demo or os.environ.get("GPUWATCH_DEMO")
    name = args.name or os.environ.get("GPUWATCH_NAME") or socket.gethostname().split(".")[0]
    me = os.path.abspath(__file__) if args.installed else ""
    signers = os.path.join(os.path.dirname(me), "update-key")
    if args.installed:
        # This copy lives on the machine. The hub still pipes its own copy in, as it does for machines without
        # one; here that is read to the end for the pinned services only, so the hub's key can't bring code along. The
        # one exception is a collector signed with the key this machine keeps, and only if it was set up to accept those.
        try:
            sent = sys.stdin.read(8000000)
        except Exception:
            sent = ""
        pins, update = pins_from(sent), update_from(sent)
        if update:
            rev, why = apply_update(update[0], update[1], me, signers)
            print(json.dumps({"update": {"rev": rev, "error": why}}), flush=True)
            if rev:
                return                      # the hub connects again and starts the new one
    else:
        try:
            pins = json.loads(PINS_JSON)
        except ValueError:
            pins = []
    source = Demo(demo) if demo else detect(args.interval)
    services = None if demo else Services(pins)
    while True:
        t0 = time.time()
        try:
            snap = source.collect()
        except Exception as e:
            snap = {"kind": "error", "error": str(e), "gpus": [], "procs": [], "host": {}}
        snap.update(hostname=name, version=VERSION, rev=COLLECTOR_REV, interval=args.interval, installed=bool(args.installed),
                    signed_updates=bool(args.installed) and os.path.isfile(signers))
        if services:
            snap["services"] = services.snapshot()
            snap["discovery"] = services.diag()
        elif demo:
            snap["services"] = demo_services(demo)
        try:
            sys.stdout.write(json.dumps(snap) + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            if hasattr(source, "close"):
                source.close()          # stop the looping nvidia-smi processes with us
            os._exit(0)
        time.sleep(max(0.05, args.interval - (time.time() - t0)))


def main():
    ap = argparse.ArgumentParser(description="gpuwatch hub (and, over SSH, its collector)")
    ap.add_argument("--hub", action="store_true", help="run the web server: collect from machines over SSH")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--interval", type=float, default=1.0, help="seconds between samples")
    ap.add_argument("--hosts", default="", help="comma list of machines to start with (first run only)")
    ap.add_argument("--name", default="", help="display name (default: hostname)")
    ap.add_argument("--state-dir", default="", help="where the hub keeps its SSH key, machine list and history")
    ap.add_argument("--ssh-user", default="", help="default SSH user (or GPUWATCH_SSH_USER)")
    ap.add_argument("--stream", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--installed", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--demo", choices=["nvidia4", "nvidia1", "apple", "applemax", "invoke", "nas", "spark"],
                    help=argparse.SUPPRESS)
    args = ap.parse_args()

    if args.stream:
        stream(args)
        return
    if not args.hub:
        ap.error("run with --hub (the web server). The unauthenticated agent mode of 1.x was removed in 2.0; "
                 "machines are collected over SSH instead, see the README.")

    os.umask(0o077)             # whatever the hub or ssh writes (known_hosts, state files) is for this user only
    hub = Handler.hub = Hub(args)
    srv = Server((args.bind, args.port), Handler)
    print("gpuwatch %s (hub) on http://%s:%d" % (VERSION, args.bind, args.port), flush=True)

    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)       # docker stop: save the history before leaving
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hub.save_state()


if __name__ == "__main__":
    main()
