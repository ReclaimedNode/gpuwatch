# gpuwatch

**An nvtop-style web dashboard for every GPU machine on your LAN: NVIDIA and Apple Silicon side by side, with no agent to install.**

One small container (the *hub*) connects to each machine over SSH, runs a tiny collector in memory, and streams live GPU stats back to a single page. It also recognises what each machine is serving (vLLM, TensorFold, mlx-serve, llama.cpp, Ollama, oMLX, InvokeAI, ComfyUI, Plex, Jellyfin, Frigate) and shows requests, queue and tokens/s.

![Fleet overview](docs/screenshots/overview.png)

Click ⧉ on any machine to open it in a floating window. Windows can be moved, resized and stacked, and they remember where you left them:

![Detail windows](docs/screenshots/windows.png)

<table>
<tr>
<td><img src="docs/screenshots/window-nvidia.png" alt="4x NVIDIA detail window"></td>
<td><img src="docs/screenshots/window-apple.png" alt="Apple Silicon detail window"></td>
</tr>
<tr>
<td><img src="docs/screenshots/nvidia-expanded.png" alt="nvtop-style expanded card"></td>
<td><img src="docs/screenshots/nas-expanded.png" alt="NAS with Plex, Jellyfin and Frigate"></td>
</tr>
</table>

## Features

- **Detail windows:** ⧉ opens a machine in a floating window that you can move, resize and stack. It shows per-GPU tiles with utilization rings and VRAM/power bars, headline tok/s with a sparkline, and a serving panel (prefill/decode tok/s, TTFT p50/p95, running/waiting, KV cache %), plus graphs and processes. Esc closes the top one.
- **Table view for many machines:** one row per machine (GPUs reporting, load, memory, hottest card, fans, power, and what needs attention), sortable, with a "problems only" filter. It is the default above 20 machines; a row opens the machine's detail window. See [Large fleets](#large-fleets).
- **Fleet overview:** one card per machine with GPU usage (a segment per GPU), GPU memory used/free, power, temperature (one reading per GPU), a CPU usage bar with RAM and CPU temperature, and status. Click a card's arrow for the full nvtop-style view: per-GPU lines, PCIe RX/TX, the CPU with a bar per core, graphs and a process table.
- **CPU:** model and core count, total and per-core usage, clock, package temperature and load average, with its own graph (15 minutes sample by sample, 1 to 24 hours from the hub's history). Nothing extra to install or allow: Linux reads `/proc` and `/sys` as the normal SSH user; macOS shows usage, P/E cores and load (clock and temperature there would need root, so they are left out). CPU power is not measured.
- **Memory pressure and swap:** a chip on the card warns when a machine runs short of memory, before the system starts stopping programs. macOS reports the level itself; on Linux it comes from the available RAM and the share of time programs spend waiting for memory, and the swap traffic in MB/s is shown next to it. See [Memory pressure on Linux](#memory-pressure-on-linux). No root needed.
- **Graphs from 1 minute to 24 hours:** the last 15 minutes sample by sample; 1, 6 and 24 hours from one-minute averages (utilization, memory, temperature, GPU power and tok/s) that the hub keeps on disk, so they survive a restart or update.
- **Energy and efficiency:** the hub counts the GPU energy each machine uses (kWh) and shows tok/s per watt next to the throughput.
- **NVIDIA** via `nvidia-smi`: utilization, VRAM, clocks, temperature, fan, power, PCIe, video encoder/decoder load, and per-process VRAM.
- **DGX Spark (GB10)** and other NVIDIA GPUs that share the system's memory: `nvidia-smi` reports no memory for them, so the bar shows the machine's unified memory (all of it in use, by CPU and GPU). Per-process GPU memory still comes from `nvidia-smi`.
- **Apple Silicon** via `ioreg`/`top` and the chip's temperature sensors (plus `powermetrics` when allowed): GPU and CPU temperature, GPU utilization, GPU-allocated memory against the wired limit (`iogpu.wired_limit_mb`), clock, power and thermal state.
- **Service detection:** finds model and media servers by their APIs.

  | Server | Shows |
  |---|---|
  | vLLM | model, running/queued, prefill and decode tok/s, TTFT p50/p95, KV cache % |
  | TensorFold | model, running/queued, prefill and decode tok/s, TTFT p50/p95, KV cache % |
  | mlx-serve (started with `--metrics`) | model, running/queued, prefill and decode tok/s, TTFT p50/p95 |
  | llama.cpp `llama-server` | model, busy slots (+ prefill/decode tok/s, queue and KV cache with `--metrics`) |
  | Ollama | loaded models |
  | oMLX and other OpenAI-compatible APIs | model list |
  | InvokeAI / ComfyUI | generating or idle, queue |
  | Plex, Jellyfin | their own GPU transcodes |
  | Frigate | cameras, fps, GPU decodes |
  | SRBMiner-MULTI (started with `--api-enable`), OneZeroMiner | algorithm, hashrate, accepted/rejected shares, hashrate per watt |

  Servers that need an API key can be pinned with their key, and unclaimed GPU `ffmpeg` streams get their own chip.
- **Fleet totals:** machines online, GPUs, total GPU memory, power, requests and tok/s.
- **Drag to reorder** machines, collapse or expand cards, and a compact mode.
- **Home Assistant** over MQTT, with discovery: every machine shows up as a device with its sensors, ready for automations and alerts.
- **Alerts on your phone** through [ntfy](https://ntfy.sh): machine offline, short of memory, GPU too hot. No broker needed.
- **Prometheus** `/metrics` and a flat JSON `/api/summary` for Homepage-style widgets.
- **Locked down:** login, CSRF protection, hash-pinned CSP, restricted SSH keys, non-root read-only container, and secrets redacted on the machine. See [SECURITY.md](SECURITY.md).

## Quick start

```sh
git clone https://github.com/ReclaimedNode/gpuwatch && cd gpuwatch
cp .env.example .env        # set GPUWATCH_PASSWORD and GPUWATCH_HUB_IP (this host's LAN IP)
docker compose up -d
```

Open `http://<host>:9180/` and sign in.

Want to look around first? Set `GPUWATCH_DEMO_FLEET=1` in `.env` to get seven simulated machines (no SSH needed).

> On TrueNAS / Dockge / Arcane / Portainer: paste `compose.yaml` as a new stack, put the `.env` values in the stack's environment, and point `./data` at a dataset with **POSIX permissions** (not an SMB/NFSv4-ACL dataset: SSH refuses private keys whose permissions it can't verify).

## Adding machines

1. Click **Manage machines**. It shows the hub's public key and a one-line command.
2. On each machine, run that command **as the account the hub should use**. A dedicated non-admin user such as `gpuwatch` is best. The command installs a restricted key:

   ```
   from="<hub IP>",restrict,command="python3 - --stream --interval 1" ssh-ed25519 AAAA… gpuwatch-hub
   ```

   It only works from the hub and can't forward ports or open a terminal. It starts `python3` with the collector the hub sends, so nothing is installed on the machine.

   **Locked (recommended):** tick **Locked** before copying the command. It then also downloads the collector from the hub into `~/.gpuwatch/` (checked against the hub's SHA-256; needs `curl`) and the key starts that copy:

   ```
   from="<hub IP>",restrict,command="python3 $HOME/.gpuwatch/gpuwatch.py --stream --installed --interval 1" ssh-ed25519 AAAA… gpuwatch-hub
   ```

   **Dedicated account:** tick that as well (it needs sudo on the machine) and the command also creates the account the hub signs in as (`GPUWATCH_SSH_USER`): no admin rights, no usable password, hidden from the Mac login window, locked. It is [scripts/gpuwatch-account.sh](scripts/gpuwatch-account.sh), handed out by the hub with its key and checksum filled in. Run with `cleanup` afterwards, it takes the hub's key away from any other account on the machine; `status` shows what is in place.

   The hub's key can then only start that collector and can't send code to the machine. The price: when a gpuwatch update changes the collector, the dashboard marks the machine (`Collector needs updating`) until its copy is replaced. It keeps working in between, and updates that only touch the hub don't ask for it. See [SECURITY.md](SECURITY.md).
3. Add the machine in **Manage machines**: `192.168.1.50` or `user@192.168.1.50[:port]`. Several at once works too, separated by commas.

**Updating every collector at once:** after such an update, **Manage machines** shows **Update all collectors**. Type your own login on the machines and paste the command it makes on a computer that can SSH to them. It visits each machine that is behind, downloads the collector from the hub, checks it and replaces the old one, and ends with a list of any it could not update. It needs sudo on the machines (a machine may ask for your password) and changes nothing else on them.

**Signed updates (optional): a button instead of the command.** Tick **Signed updates** before you copy that command (or the one that sets a machine up). It also puts gpuwatch's public release key on the machine, in `~/.gpuwatch/update-key`. After that, **Update N machines** under **Manage machines** sends the new collector over the connection the hub already has, eight machines at a time. Each machine checks for itself that the collector is signed with that key and newer than its own, tries it, and only then replaces the old one (kept as `gpuwatch.py.old`). Anything else is refused and it carries on as it was. It needs `ssh-keygen` from OpenSSH 8.1 or newer on the machine. To turn it off on a machine, delete `update-key`. The option only shows in images built with a release key.

**Requirements on each machine:** an SSH server and `python3` (3.8+, standard library only).
- **Linux + NVIDIA:** `nvidia-smi` must work for that user.
- **DGX Spark:** same as any Linux + NVIDIA machine, nothing extra.
- **macOS:** turn on *System Settings → General → Sharing → Remote Login*. `python3` comes from the Xcode Command Line Tools.
- **macOS, optional, for GPU clock/power/thermal:** allow exactly this one command:

  ```sh
  echo "$USER ALL=(root) NOPASSWD: /usr/bin/powermetrics --samplers gpu_power\,thermal -i 1000 -n 1" | sudo tee /etc/sudoers.d/gpuwatch >/dev/null && sudo chmod 440 /etc/sudoers.d/gpuwatch && sudo visudo -cf /etc/sudoers.d/gpuwatch
  ```

  Don't grant `/usr/bin/powermetrics` without arguments; it can write files as root.
- **TrueNAS SCALE host:** create a user with *SSH Access* only (no SMB, no TrueNAS access, password disabled), paste the restricted key, and give it a home directory on a pool. On TrueNAS itself the hub connects from the Docker network: tick **this machine is the one the hub runs on**, which adds `172.16.0.0/12` to `from=`.

## Configuration

| Variable | Default | |
|---|---|---|
| `GPUWATCH_PASSWORD` | generated, printed once in the log | login passphrase (stored hashed). Once the hub has started with it you can remove it from `.env`: the hash in `data/` is what counts, until you set a new one |
| `GPUWATCH_TOTP_SECRET` | off | a base32 secret: sign-in then also asks for the 6-digit code of an authenticator app (see [Sign-in](#sign-in)) |
| `GPUWATCH_SESSION_DAYS` | `30` | how long a sign-in lasts (an hour, `0.04`, to a year). **Manage machines** has **Sign out everywhere** |
| `GPUWATCH_ALERT_SECURITY` | on | with ntfy set up, also send a message for a new sign-in, refused sign-in floods, a changed machine list or pinned service, a trusted host key and Sign out everywhere; `0` = only write them to the log |
| `GPUWATCH_HTTPS_ONLY` | off | `1` = sign-in and sessions only for requests that came through HTTPS (your reverse proxy sets `X-Forwarded-Proto: https`); plain port 9180 still serves `/healthz`, and `/metrics` and `/api/summary` with the API token. With `GPUWATCH_TRUSTED_PROXY` set, only that proxy is believed |
| `GPUWATCH_HIDE_ARGS` | off | `1` = the process list shows programs without their arguments (`python3 -m vllm.server`, `ffmpeg`), so nothing a command line carries can show up |
| `GPUWATCH_HUB_IP` | none | this host's LAN IP, shown in the `from=` lock of the key command |
| `GPUWATCH_SSH_USER` | `gpuwatch` | user for machines added without `user@` |
| `GPUWATCH_API_TOKEN` | generated | read-only token for `/metrics` and `/api/summary` |
| `GPUWATCH_TRUSTED_PROXY` | none | your reverse proxy's address or network as the hub sees it (comma-separated for several). Sign-in tries are then counted per visitor instead of all against the proxy. The log names the address at the first sign-in through a proxy |
| `GPUWATCH_DEMO_FLEET` | off | `1` = simulated machines |
| `GPUWATCH_DEMO_RIGS` | `0` | with the demo fleet: this many simulated 8-GPU rigs on top (up to 1000), to see the table view |
| `GPUWATCH_MAX_MACHINES` | `64` | how many machines the hub accepts (up to 1024). Raise the container's limits with it: [Large fleets](#large-fleets) |
| `GPUWATCH_PORT` | `9180` | listen port inside the container |
| `GPUWATCH_MQTT_HOST` | off | MQTT broker to publish to (see [Home Assistant](#home-assistant-mqtt)) |
| `GPUWATCH_MQTT_PORT` | `1883` (`8883` with TLS) | broker port |
| `GPUWATCH_MQTT_USER`, `GPUWATCH_MQTT_PASSWORD` | none | broker login |
| `GPUWATCH_MQTT_TLS` | off | `1` = connect with TLS (the broker's certificate must be trusted by the container) |
| `GPUWATCH_MQTT_PREFIX` | `gpuwatch` | topic prefix |
| `GPUWATCH_MQTT_DISCOVERY` | `homeassistant` | Home Assistant discovery prefix; `off` to publish states only |
| `GPUWATCH_MQTT_INTERVAL` | `10` | seconds between state updates |
| `GPUWATCH_NTFY_URL` | off | ntfy topic to send alerts to, e.g. `https://ntfy.sh/your-topic` (see [Alerts](#alerts-ntfy)) |
| `GPUWATCH_NTFY_TOKEN` | none | ntfy access token, if the topic needs one |
| `GPUWATCH_NTFY_CLICK` | none | page to open when an alert is tapped, e.g. this dashboard's address |
| `GPUWATCH_ALERT_OFFLINE_SECONDS` | `120` | how long a machine must be silent before it counts as offline (at least 30) |
| `GPUWATCH_ALERT_GPU_TEMP` | `85` | GPU temperature in °C that triggers an alert after a minute; `0` = off |
| `GPUWATCH_ALERT_MAC_GPU_TEMP` | `100` | The same for Macs, whose chips are made to run hotter; `0` = off |
| `GPUWATCH_ALERT_GPU_LOST` | on | alert when a machine reports fewer GPUs than it has before, for a minute; `0` = off |
| `GPUWATCH_ALERT_FAN` | on | alert when a GPU at 70°C or more has its fan at 0% for a minute; `0` = off |
| `GPUWATCH_ALERT_MINER` | on | alert when a machine that was mining has had no hashrate for 5 minutes; `0` = off |
| `GPUWATCH_ALERT_REJECTED_PERCENT` | `10` | alert when this share of the last half hour's mining shares was rejected; `0` = off |

Agent-side settings (read by the `gpuwatch` process on each machine, e.g. set in its environment; not the hub container):

| Variable | Default | |
|---|---|---|
| `GPUWATCH_RESCAN_HOURS` | `6` | full scan of listening ports for model servers; between scans, known services are checked (TCP connect) and only ports that just started listening are probed, both every 30 seconds; the known services' version and model list are re-read every 5 minutes and right after a restart |
| `GPUWATCH_SKIP_PORTS` | none | extra comma-separated ports never probed (arr stack, FlareSolverr and similar are skipped by default) |

The `data/` volume holds the hub's SSH key, known hosts, machine list, pins, the password hash, sign-in sessions (hashed) and the 24-hour history with the energy counters. Keep it private and back it up.

## Sign-in

One passphrase signs in. For a second step, set `GPUWATCH_TOTP_SECRET` and the login page also asks for the 6-digit code from an authenticator app (Apple Passwords, Bitwarden / Vaultwarden, Google Authenticator, 1Password, …):

1. Make a secret: `python3 -c "import base64, secrets; print(base64.b32encode(secrets.token_bytes(20)).decode())"`
2. Put it in `.env` as `GPUWATCH_TOTP_SECRET=…` and restart the hub. Everyone is signed out.
3. In the authenticator app, add an account by hand ("enter a setup key"): that secret, time-based, 6 digits.

A code works once, and the hub's clock may be up to 30 seconds off the phone's. If the secret can't be read the hub refuses to start instead of running without it. To have accounts per person, or passkeys, put gpuwatch behind a sign-in proxy such as authentik instead; the dashboard copes with being signed out by one.

Sign-in tries are limited (5 per address, then one every 3 seconds), see [SECURITY.md](SECURITY.md).

## Alerts (ntfy)

1. In the ntfy app, subscribe to a topic with a name nobody will guess. On the public ntfy.sh, **anyone who knows the topic name can read it**, so treat it like a password.
2. Set `GPUWATCH_NTFY_URL=https://ntfy.sh/<that topic>` (or the address of your own ntfy server) and recreate the container.
3. Open **Manage machines** and press **Send a test**.

| Alert | When | All-clear |
|---|---|---|
| Offline | no data for 2 minutes | back for 30 seconds |
| Almost out of memory | memory pressure `critical` for 10 seconds | `normal` for a minute |
| Short of memory, or slowed down by memory (Linux, with RAM to spare) | memory pressure `warning` for 2 minutes | `normal` for a minute |
| GPU too hot | 85°C or more for a minute | 80°C or less for a minute |
| Stopped mining | a machine that was mining has no hashrate, or its miner is gone, for 5 minutes | hashrate for a minute |
| Many rejected shares | 10% or more of the last half hour's shares (at least 20) | under 5% for a minute |

Messages contain the machine's name and the reading, nothing else. gpuwatch can't report its own failure: let something on another machine (Uptime Kuma, for example) watch `http://<host>:9180/healthz`.

### Memory pressure on Linux

Programs waiting for memory and memory running out are two things. A machine that swaps can keep its programs waiting with half its RAM available: it is slow, but nothing is about to be stopped.

| Level | When |
|---|---|
| `critical` | less than 10% of the RAM is available **and** all programs together waited for memory 10% or more of the last 10 seconds; or less than 4% is available, waiting or not |
| `warning` | some program waited 10% or more of both the last 10 seconds and the last minute. With 10% or more of the RAM available the alert calls it a slowdown, otherwise short of memory |
| `normal` | anything else, including a stall of a few seconds |

Available RAM is the kernel's `MemAvailable`, plus the part of ZFS's read cache that ZFS gives back on demand. The waiting times are `/proc/pressure/memory` (kernel 4.20 or newer); without them, only the 4% rule applies. The limits are `MEM_LOW`, `MEM_VERY_LOW` and `MEM_STALL` in `gpuwatch.py`. A machine whose RAM fills up within seconds can lose a program before the alert goes out, because `critical` has to last 10 seconds.

## Large fleets

gpuwatch was built for a handful of machines, and it also copes with a room full of rigs:

- **Table view** (the `table` box in the top bar, on by default above 20 machines): one row per machine, click a column to sort, tick `problems only` to see just the machines that need a look.
- **Your own order, and pages of cards:** in the table, drag a row by its ⠿ to where you want it, or sort by a column and press **Keep this order**. The cards follow that order, and with more than 10 machines the card view gets page controls at the bottom (10, 20, 50, 100 or all per page). The order is saved on the hub, so every browser sees it.
- **Adding many machines at once:** in **Manage machines**, type a range such as `192.168.1.10-40` or `miner@192.168.1.10-40:22`. Several ranges and addresses can go in one line, separated by spaces.
- **A missing GPU:** the hub remembers the most GPUs each machine has reported. When fewer report, the card and the table say `7 of 8`, and an alert goes out after a minute. If it stays that way for a day, the lower number becomes the machine's normal.
- **A stopped fan:** a card at 70°C or more with its fan at 0% is marked, and alerted on after a minute. Cards whose fans rest while cool are left alone.
- The page asks the hub for the whole fleet in one compressed request a second, however many machines there are, and fetches a machine's history only when you open it.

Above the default 64 machines, set `GPUWATCH_MAX_MACHINES` and raise the two limits in `compose.yaml` to match. Per machine the hub keeps one SSH connection open, so allow roughly:

| | |
|---|---|
| `pids_limit` | 150 + 4 for each machine |
| `mem_limit` | 150 MB + 0.5 MB for each GPU |

For 200 rigs of 8 cards that is `pids_limit: 950` and `mem_limit: 1g`. Each machine still needs the hub's key, as in [Adding machines](#adding-machines); the dashboard's setup command is the same for all of them, so it suits a loop or your usual provisioning tool.

### Mining programs

gpuwatch reads the stats page of **SRBMiner-MULTI** and **OneZeroMiner** on the machine itself, over the same SSH connection as everything else:

- **SRBMiner-MULTI:** start it with `--api-enable` (port 21550 unless you change it).
- **OneZeroMiner:** nothing to do, its API is on by default (port 3001, or 63002 in its HiveOS package).

Another port works too, as long as it is below 49152. The miner's port does not have to be reachable from the network. You get the hashrate per algorithm, accepted and rejected shares and hashrate per watt on the card and in the detail window, a `HASHRATE` column in the table, totals per algorithm, alerts, and `gpuwatch_miner_*` in Prometheus. gpuwatch only reads: it never pauses or restarts a miner, and wallet addresses are not collected.

**Not yet tested on a live rig.** Neither program documents its JSON, so this follows the field names other open-source tools read. If something is missing or wrong, open an issue with the output of `curl -s http://127.0.0.1:21550` (or `:3001`), wallet address removed.

Other mining programs, fan control and clock control are not supported.

## Signing releases

For whoever publishes the image (you, if you run a fork). Once:

1. Make a key on your own computer: `ssh-keygen -t ed25519 -N "" -C gpuwatch-release -f gpuwatch-release`.
2. In the repository's **Settings → Environments**, create `collector-signing`, add yourself under **Required reviewers**, and limit **Deployment branches** to `main`. Add the contents of the file `gpuwatch-release` as the environment secret `COLLECTOR_SIGNING_KEY`. Keep the file itself somewhere safe and offline.
3. Put the first two words of `gpuwatch-release.pub` in `RELEASE_KEY` in `gpuwatch.py`.

From then on, a push to `main` that raises `COLLECTOR_REV` waits for your approval in the **Actions** tab before the image is published. Other pushes don't ask. Machines trust the key they were given, so after changing the key each machine needs the update command once more.

## Home Assistant (MQTT)

Point the hub at the broker Home Assistant uses and every machine appears under **Settings → Devices & services → MQTT** on its own, with nothing to configure in Home Assistant:

```yaml
    environment:
      GPUWATCH_MQTT_HOST: 192.168.1.20
      GPUWATCH_MQTT_USER: gpuwatch
      GPUWATCH_MQTT_PASSWORD: ${GPUWATCH_MQTT_PASSWORD}
```

Each machine becomes a device with these entities: GPU utilization (average and busiest GPU), GPU memory (percent, used, free), GPU power, GPU energy (kWh, usable in the Energy dashboard), GPU temperature, tokens per second, efficiency (tok/s per watt), requests running and queued, CPU, CPU temperature, CPU load (1 min), RAM, swap used, memory pressure (`normal`, `warning` or `critical`), the loaded model, and a **Reporting** connectivity sensor that turns off when the machine stops answering. That last one and memory pressure are the ones to alert on.

Topics, if you want them elsewhere:

| Topic | Payload |
|---|---|
| `gpuwatch/status` | `online` / `offline` (the hub itself, as a last will) |
| `gpuwatch/fleet` | fleet totals, same JSON as `/api/summary` |
| `gpuwatch/<machine>/availability` | `online` / `offline` |
| `gpuwatch/<machine>/state` | one machine, same JSON as `/api/summary/<machine>` |

`<machine>` is the address you added it under with everything but letters and digits turned into `_` (`192.168.1.50` becomes `192_168_1_50`). **Manage machines** shows whether the hub is connected to the broker.

## Prometheus and Homepage

Both endpoints take the API token from **Manage machines** as `Authorization: Bearer <token>`.

```yaml
# prometheus.yml
- job_name: gpuwatch
  metrics_path: /metrics
  authorization: { credentials: "<token>" }
  static_configs: [{ targets: ["gpuwatch-host:9180"] }]
```

Metrics (all prefixed `gpuwatch_`):

| | |
|---|---|
| Machine | `up`, `sample_age_seconds`, `host_cpu_percent`, `host_memory_used_bytes`/`_total_bytes`, `host_swap_used_bytes`/`_total_bytes`, `host_memory_pressure_level` (0 normal, 1 warning, 2 critical), `host_memory_stall_percent`, `host_memory_available_bytes`, `host_swap_in_megabytes_per_second`/`_out_` (Linux), `energy_watt_hours_total`, `tokens_per_joule` (tok/s per watt) |
| CPU | `host_cpu_core_utilization_percent` (label: `core`), `host_cpu_temperature_celsius`, `host_cpu_clock_mhz`, `host_cpu_threads`, `host_load1`/`5`/`15` |
| GPU | `gpu_utilization_percent`, `gpu_memory_used_bytes`/`_total_bytes`, `gpu_power_watts`, `gpu_power_limit_watts`, `gpu_temperature_celsius`, `gpu_fan_speed_percent`, `gpu_clock_graphics_mhz`, `gpu_clock_memory_mhz`, `gpu_encoder_utilization_percent`, `gpu_decoder_utilization_percent`, `gpu_pcie_rx_megabytes_per_second`/`_tx_` |
| Process | `process_gpu_memory_bytes` (labels: `pid`, `user`, `command`, `gpu`) |
| Service | `service_requests_running`/`_queued`, `service_tokens_per_second`, `service_prefill_tokens_per_second`, `service_kv_cache_usage_ratio`, `service_ttft_p50_seconds`/`_p95_seconds`, `service_models_loaded`, `service_cameras`, `service_camera_fps` |
| Mining | `miner_hashrate` (H/s), `miner_pool_hashrate`, `miner_shares_accepted_total`, `miner_shares_rejected_total` (label: `algorithm`) |
| Hub | `build_info` |

Energy and efficiency count GPU power only (what `nvidia-smi` or `powermetrics` reports), not the whole machine at the wall.

```yaml
# Homepage services.yaml
- GPUs:
    - gpu-rig:
        href: https://gpuwatch.example.lan/
        widget:
          type: customapi
          url: http://gpuwatch-host:9180/api/summary/192.168.1.50
          headers:
            Authorization: Bearer <token>
          mappings:
            - { field: gpu_util, label: GPU, suffix: "%" }
            - { field: mem_free_gb, label: Free, suffix: " GB" }
            - { field: tps, label: tok/s }
```

Other fields: `gpu_util_max`, `mem_used_gb`, `mem_percent`, `power_w`, `energy_kwh`, `temp_max_c`, `tps_per_watt`, `cpu_percent`, `cpu_temp_c`, `cpu_clock_mhz`, `load_1m`, `ram_percent`, `swap_used_gb`, `swap_in_mb_per_s`, `swap_out_mb_per_s`, `ram_available_gb`, `mem_stall_percent`, `mem_pressure`, `running`, `queued`, `model`.

`/api/summary` gives fleet totals; `/api/summary/<ip-or-hostname>` gives one machine.

## How it works

For each machine, the hub keeps one SSH session open and pipes `gpuwatch.py` into the remote `python3` (`--stream` mode). The collector prints one JSON line per second and exits as soon as the session closes. Nothing is installed or written on the machine. Dropped sessions reconnect with backoff, and a session that stays up but stops sending (a hung `nvidia-smi`, a frozen machine) is marked stalled after 15 seconds and reconnected.

On NVIDIA machines the collector keeps two `nvidia-smi` processes running in loop mode for GPU stats and `dmon` instead of starting new ones every second; only the short process-list query still runs per sample. If a driver's `nvidia-smi` can't do that, it falls back to one run per sample by itself.

The page reads everything through the hub (`/proxy/<machine>/stats`), so it works behind an HTTPS reverse proxy.

The standalone agent of 1.x (`install.sh`, an unauthenticated HTTP service on each machine) was removed in 2.0. If you still run it somewhere, uninstall it with the 1.x `install.sh --uninstall` and add the machine to the hub instead.

## Checking the image

Every published image comes with a signed statement that it was built by this repository's workflow from a given commit. To check one:

```sh
gh attestation verify oci://ghcr.io/reclaimednode/gpuwatch:latest --owner ReclaimedNode
```

## Development

```sh
python3 -m unittest discover -s tests -v      # standard library only; uses a fake nvidia-smi
GPUWATCH_DEMO_FLEET=1 GPUWATCH_PASSWORD=dev python3 gpuwatch.py --hub --state-dir ./data
```

Releases: bump `VERSION` in `gpuwatch.py`, add the section to [CHANGELOG.md](CHANGELOG.md), and push a `vX.Y.Z` tag. CI checks that the tag matches, publishes the versioned images and creates the GitHub release.

## Troubleshooting

- **"SSH key not authorized":** the key line isn't in that user's `~/.ssh/authorized_keys`, or the `from=` address doesn't match where the hub connects from.
- **"host key changed":** the machine answers with a different SSH host key than the one the hub pinned the first time. After a reinstall or a hardware swap that is expected: click **Trust new host key** on its card. If nothing changed on that machine, find out what is answering at that address first.
- **"stalled":** the SSH session is up but no data arrives. The hub reconnects by itself; if it keeps happening, run `nvidia-smi` on that machine and see whether it hangs.
- **mlx-serve shows no live numbers:** it only reports them when it is started with `--metrics`.
- **NVIDIA box shows no GPUs:** run `nvidia-smi` as the SSH user.
- **Mac shows N/A for GPU% / memory:** `ioreg -r -d 1 -w 0 -c IOAccelerator | grep PerformanceStatistics` should print values.
- **A service shows "API key needed":** pin it under **Manage machines → Pinned services** with `http://localhost:<port>` and its key.
- **Behind a sign-in proxy (authentik, Authelia, ...):** when the proxy's session expires, the open page reloads itself so the proxy can sign you in again (at most once a minute).
- **Updating:** `docker compose pull && docker compose up -d`. Sign-ins, the 24-hour history and the energy counters carry over.

## License

MIT, see [LICENSE](LICENSE).
