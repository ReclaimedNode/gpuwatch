# Changelog

## 2.12.0

The collector changed: locked machines show `Collector needs updating` until you update them. They keep working in between, and the hub already corrects the false `critical` of older collectors. Only Linux machines gain something from it.

### Changed
- **Memory pressure on Linux is `critical` only when RAM is really running out**: under 10% available while programs wait for memory, or under 4% available in any case. Until now, programs waiting was enough, so a machine that was swapping with more than half its RAM available was reported as almost out of memory. macOS levels are unchanged: they come from the system.
- **A short stall no longer counts.** `warning` needs the last minute's average as well as the last 10 seconds'.
- **Alerts say what is going on**: RAM available, time spent waiting, swap in use and swap traffic. With RAM to spare the alert is "slowed down by memory", and only `critical` says that the system may stop programs. The chip's tooltip and the "problems" column say the same.
- On a ZFS server, the part of the read cache that ZFS gives back on demand counts as available. The RAM figure on the card is unchanged.

### Added
- **Live swap traffic** (MB/s in and out) and available RAM in the expanded card, in Prometheus (`host_swap_in_megabytes_per_second`, `host_swap_out_megabytes_per_second`, `host_memory_available_bytes`) and in `/api/summary` and MQTT (`swap_in_mb_per_s`, `swap_out_mb_per_s`, `ram_available_gb`, `mem_stall_percent`).

### Fixed
- A machine whose kernel or container doesn't report `MemAvailable` was shown with all its RAM in use.

## 2.11.1

The collector is unchanged: locked machines need no update.

### Added
- **An icon for the browser tab**: a GPU chip with load bars, on the dashboard and the sign-in page, and for a bookmark on a phone's home screen.

## 2.11.0

The collector changed: locked machines show `Collector needs updating` until you update them. They keep working in between. Only Macs gain something from it.

### Added
- **Temperatures on Apple Silicon.** GPU and CPU temperature of a Mac, on the card, in the detail window and graphs, in Prometheus, Home Assistant and `/api/summary`. They are read from the chip's own sensors through the system management controller, which any user may do: no sudo rule and nothing to install. Each is the average of that part's sensors.
- `GPUWATCH_ALERT_MAC_GPU_TEMP` (default 100): the temperature alert for Macs, whose chips are made to run hotter than graphics cards. `GPUWATCH_ALERT_GPU_TEMP` now applies to the other machines only.

## 2.10.3

The collector is unchanged: locked machines need no update.

### Changed
- **GPU memory is shown per GPU on the cards.** A machine with several GPUs had one bar for all its memory, so a full GPU beside an empty one looked half full. The bar now has one segment per GPU, like the usage bar, with each GPU's own use under it (up to four GPUs) and its total and free memory when you point at it. The machine's sum stays above the bar.

## 2.10.2

The collector is unchanged: locked machines need no update.

### Fixed
- **Cards no longer open without being asked.** All tabs of a browser shared one list of open cards, and a tab read it again whenever it reloaded, which it does by itself after a hub update. Cards opened in another tab, or long ago, then appeared open. Each tab now keeps its own list, also across a reload; a new tab starts with the cards last left open in that browser.

### Changed
- A card opens and closes with its arrow, now a button, and no longer with a click anywhere on its header.

## 2.10.1

The collector is unchanged: locked machines need no update.

### Fixed
- **Cards no longer grow and shrink by themselves.** When a model server started working, its label got longer (`3 running · 2 queued · 48.3 tok/s`), and on a machine with several services the labels wrapped onto a second line and back with every request. A card now keeps the tallest height it has needed until the window's width changes or the page is reloaded, so it can still grow once.

## 2.10.0

The collector changed: locked machines need the update command once more. Tick **Signed updates** when you copy it, and it is the last time.

### Added
- **Signed updates: update every machine with one button.** Under **Manage machines**, the hub sends the new collector to the locked machines that are behind, eight at a time. Each machine checks for itself that it is signed with the gpuwatch release key and newer than its own, tries it, and only then replaces the old one. Optional, and set per machine with your own login: a hub that was taken over can't turn it on, and can't make a machine run anything but a genuine, newer release. See [SECURITY.md](SECURITY.md).
- Each card shows how its update is going, and why if a machine refused.
- `gpuwatch-account.sh` takes `--signed-updates` for `install` and `update`, and `status` says whether a machine accepts them.
- The build signs the collector once per collector revision, after a person approves it on GitHub.
- A merge to `main` with a new `VERSION` now makes the version tag, the versioned image and the GitHub release by itself.

## 2.9.0

The collector changed: locked machines show `Collector needs updating` until you run the new update command. They keep working in between.

### Added
- **Mining stats from SRBMiner-MULTI and OneZeroMiner**: hashrate per algorithm, accepted and rejected shares and hashrate per watt on the card and in the detail window, a `HASHRATE` column in the table, totals per algorithm, `gpuwatch_miner_*` in Prometheus and `mining` in `/api/summary`. SRBMiner needs `--api-enable`. Read only, and wallet addresses are not collected. Built from the field names other open-source tools read; **not yet tested on a live rig**.
- **Alerts for miners**: a machine that was mining and has had no hashrate for 5 minutes (`GPUWATCH_ALERT_MINER=0` turns it off), and 10% or more rejected shares over half an hour (`GPUWATCH_ALERT_REJECTED_PERCENT`).
- **Update all collectors**: under **Manage machines**, one command that updates the collector on every locked machine that is behind, with your own SSH login and sudo. `gpuwatch-account.sh update` does the same for one machine.

### Fixed
- Running the account script again on a machine left the old collector running until the hub's next reconnect. It is now restarted right away.

## 2.8.0

For people with many machines. Nothing changes for a small fleet, and the collector is unchanged: locked machines need no update.

### Added
- **Table view**: one row per machine with GPUs reporting, load, memory, hottest card, fan range, power and what needs attention. Columns sort, `problems only` hides the healthy machines, and a row opens the machine's detail window. It is the default above 20 machines.
- **Ordering from the table, and pages of cards**: drag table rows into the order you want, or sort and press `Keep this order`; the cards follow it. Above 10 machines the card view is paged (20 per page unless you pick another size), with the controls at the bottom.
- **Adding machines from a range**: `192.168.1.10-40`, with a user and port if needed.
- **A missing GPU is noticed.** The hub remembers how many GPUs each machine has had; when fewer report, the card and table show `7 of 8` and an alert goes out after a minute (`GPUWATCH_ALERT_GPU_LOST=0` turns it off). After a day the lower count is taken as normal.
- **A stopped fan is noticed**: fan at 0% on a card at 70°C or more, alerted after a minute (`GPUWATCH_ALERT_FAN=0` turns it off).
- `GPUWATCH_MAX_MACHINES` (default 64, up to 1024), `GET /fleet` (every machine in one answer), and `GPUWATCH_DEMO_RIGS` for trying the table with simulated rigs.

### Changed
- The dashboard makes one request a second for the whole fleet instead of one per machine, and the hub compresses large answers. A machine's history is fetched when its card or window is opened, not for every machine at page load.
- Up to 32 GPUs per machine are shown (was 16).
- `compose.yaml`: `pids_limit` 256 → 512, so 64 machines fit with room to spare.

## 2.7.2

### Changed
- **Each card says on its right, under "online", whether the machine's collector is current**: `Collector current` in green or `Collector needs updating` in red (hover for what to do). It replaces the chip that only appeared when a collector was behind. The demo fleet has one machine in each state.

## 2.7.1

### Fixed
- **A locked machine looked out of date when it was not.** Its card said `Collector: installed on this machine (v2.6.0)` next to a hub on 2.7.0, although that collector is the current one. The card now says "up to date", and names a version only when the collector really is older than the hub's. A dashboard left open across a hub update also kept the old page, which marked every locked machine for an update; an open dashboard now reloads itself once when the hub's version changes.

### Security
- The four findings of the first code scan, none of them a hole: the MQTT TLS connection now states TLS 1.2 as its minimum instead of relying on Python's default; the notice about an unreadable `GPUWATCH_TRUSTED_PROXY` entry and the one about a short passphrase no longer look like they print a secret (they never did); and the dashboard's script hash is computed without a regular expression over HTML.

## 2.7.0

### Added
- **Dedicated account, in one command.** Under **Manage machines**, tick **Dedicated account** and the command creates the account the hub signs in as on that machine (no admin rights, no usable password, hidden from the Mac login window), installs the collector locked in its home, lets it read GPU power on a Mac, tests it, and afterwards (`cleanup`) takes the hub's key away from every other account there. It is `scripts/gpuwatch-account.sh`, which the hub hands out with its own key, address and checksum filled in, and which is checked against the hub's checksum before it runs with sudo. Linux and macOS; on TrueNAS the account has to be made in its web page first.
- **Security events in the log and on your phone.** A new sign-in (with the address it came from), sign-in tries being refused, a changed machine list, edited pinned services, a newly trusted host key and Sign out everywhere each write a `gpuwatch: security:` line to the log and, with ntfy set up, send a message. `GPUWATCH_ALERT_SECURITY=0` keeps them in the log only.
- **Sign out everywhere** under **Manage machines**, and `GPUWATCH_SESSION_DAYS` for how long a sign-in lasts (default 30 days, as before).
- **Signed images and code scanning.** Each published image now carries a signed statement of the workflow and commit it was built from (`gh attestation verify oci://ghcr.io/reclaimednode/gpuwatch:latest --owner ReclaimedNode`), and CodeQL scans the Python, the dashboard's JavaScript and the workflows on every change and weekly.

### Changed
- A locked machine is only marked for an update when the collector's own code changed, not at every release. Collectors from 2.6.0 are current.

## 2.6.0

A security review of the hub and the collector, and what came out of it. Nothing stops working if you change nothing; the two things worth doing afterwards are in **Added**.

### Added
- **Locked machines.** Until now the hub's SSH key started `python3` on each machine with the collector the hub sent, so whoever held that key, or took over the hub, could run their own code there. Tick **Locked** under **Manage machines** and the command also puts a copy of the collector in `~/.gpuwatch/` on the machine (downloaded from the hub, checked against the hub's SHA-256) and makes the key start that copy. What the hub sends is then read for the pinned services only and never run. After an update the dashboard shows `collector v… / hub is v…` on machines whose copy is older; they keep working until you run the command again. The expanded card says which way each machine runs.
- **`GPUWATCH_TRUSTED_PROXY`**: behind a reverse proxy, sign-in tries are counted per visitor (from the proxy's `X-Forwarded-For`) instead of all against the proxy's address. The log names the address to set at the first sign-in that comes through a proxy.
- `/collector.py` serves the collector for the Locked install, to a session or to the download code in the install command. That code is replaced every half hour and stops working after an hour, so what stays in a machine's shell history opens nothing.
- **A second step at sign-in (optional).** Set `GPUWATCH_TOTP_SECRET` and the login page also asks for the 6-digit code of an authenticator app. A code works once; turning it on, off or changing it signs everyone out.
- **`GPUWATCH_HTTPS_ONLY=1`**: sign-in and sessions only for requests that came through your HTTPS reverse proxy. On plain port 9180 the login page says to use the https address; `/healthz` and the API token keep working there.
- **`GPUWATCH_HIDE_ARGS=1`**: the process list shows programs without their arguments. Redaction is pattern matching; this leaves nothing to match.
- `GPUWATCH_PASSWORD` can be taken out of `.env` after the first start (it always could: only the hash in `data/` is used after that). `.env.example` and the README now say so.

### Security
- **A flood of wrong passwords could take the dashboard down.** Every failed sign-in kept a thread waiting its turn for a delay, with no limit on how many: 150 wrong passwords sent at once left 150 threads waiting for minutes, enough to hit the container's process limit, which the SSH sessions to the machines share. Sign-in tries are now counted before the password is looked at and refused straight away (HTTP 429) once there are too many: 5 per client address and then one every 3 seconds, 10 for everyone together and then one a second. No more than two password hashes are computed at a time.
- **The web server works on at most 128 requests at once, 48 per client address.** A connection over the limit is closed instead of getting a thread, so connections left hanging can't use up the process limit either.
- **The collector no longer follows redirects.** A service on a machine could answer a probe with a redirect to another host, and the collector would fetch that address and send a pinned service's API key along with it.
- **The example passphrase from `.env.example` is refused.** It is public. With it in `GPUWATCH_PASSWORD` the hub now ignores it, says so in the log and generates a passphrase as if none was set. A passphrase under 12 characters gets a warning in the log.
- **The key command no longer allows `172.16.0.0/12` on every machine.** That range is only needed on the machine the hub itself runs on (Docker connects from it) and is now behind a checkbox. Lines already installed keep it until the command is run again.
- **ssh and ssh-keygen start without the hub's settings.** They used to inherit the login password, API token, MQTT password and ntfy token in their environment.
- More command-line secrets are hidden on the machine: `Authorization: Basic …` (and any other scheme), `-u user:password`, `--pass`, `--passphrase` and `sshpass -p`.
- The `Server` header no longer gives the gpuwatch and Python versions to someone who has not signed in.
- Files the hub writes are created for its own user only (`umask 077`, which now covers `known_hosts` too), and the container's start-up no longer follows a symbolic link in `/data` when it hands the folder to `nobody`.
- ssh is told to use the key only (`PreferredAuthentications=publickey`) and not to take extra host keys from a server (`UpdateHostKeys=no`).
- The image is built from a base image pinned by digest. The build pins every GitHub Action to a commit instead of a tag, stops leaving the checkout token in the working copy, and fails on known high-severity vulnerabilities in the image, not only critical ones.

### Changed
- [SECURITY.md](SECURITY.md) is rewritten to cover all of the above, and says plainly what the hub's SSH key is worth on a machine that is not locked.

## 2.5.0

### Added
- **Alerts on your phone through [ntfy](https://ntfy.sh)**, sent by the hub itself, without a broker or Home Assistant. Set `GPUWATCH_NTFY_URL` to a topic (`https://ntfy.sh/your-topic` or your own server) and gpuwatch tells you when a machine has been offline for 2 minutes, when one runs short of memory, and when a GPU stays at 85°C or more for a minute, with a second message when it is over. Problems that start together arrive as one message, and what can't be sent is kept and tried again. **Manage machines** shows whether it works and has a **Send a test** button.

## 2.4.0

### Added
- **Memory pressure and swap.** The expanded card and the detail window show swap use and whether the machine is short of memory (`normal`, `warning`, `critical`), and the overview card shows a chip as soon as it is. macOS reports the level itself; on Linux it comes from the kernel's pressure figures (`/proc/pressure/memory`): warning when some work spent 10% of the last 10 seconds waiting for memory, critical when all of it did. No root needed. In Home Assistant / MQTT and `/api/summary` as `swap_used_gb` and `mem_pressure`, in Prometheus as `host_swap_used_bytes`, `host_swap_total_bytes`, `host_memory_pressure_level` and `host_memory_stall_percent`.
- **mlx-serve is recognised** instead of being labelled llama.cpp, with running and queued requests, prefill and decode tok/s and TTFT. It has to be started with `--metrics`; without it the dashboard says so.

### Fixed
- **A service could be missing for up to `GPUWATCH_RESCAN_HOURS`** if it was down for more than about 90 seconds, or started after the last full scan. The list of listening ports is now compared every 30 seconds and a port that is new gets probed, again after a while if its model is still loading. Ports that were already there are still left alone between full scans.
- A vision or chat server that also lists a Whisper model (mlx-vlm does) was labelled as a speech server.

## 2.3.0

### Added
- **TensorFold servers show their live numbers:** running and queued requests, prefill and decode tok/s, TTFT and KV cache use, from its `/metrics` and `/health`.

### Fixed
- A TensorFold server that also answers Ollama's API was labelled Ollama.

## 2.2.0

### Added
- **DGX Spark (GB10) support.** Its GPU shares the system's memory and `nvidia-smi` answers `[N/A]` for memory used and total, which left the memory bar empty and counted the machine as 0 GB in `/api/summary`, Home Assistant and the fleet totals. Such a GPU now shows the machine's unified memory, labelled `UNIFIED MEM`: everything in use by CPU and GPU, from `/proc/meminfo`. The demo fleet has one.
- CPU names on ARM machines, whose `/proc/cpuinfo` has only part numbers (a Spark shows `10x Cortex-X925 + 10x Cortex-A725`), and the Spark's CPU temperature (its hottest core).

### Fixed
- The maximum CPU clock was read from the first core, which is a slow one on some CPUs with mixed cores. It is now the fastest core's.

### Security
- The image installs Alpine's current security updates when it is built, which the base image can lag behind (krb5 CVE-2026-155441, busybox, sqlite).

## 2.1.1

### Changed
- **A temperature for every GPU on the overview card.** A machine with several GPUs used to show only the hottest one (marked `max`). The card now lists each GPU's temperature in GPU order, each coloured by its own threshold (yellow from 75°C, red from 85°C); a GPU with no reading shows as a dash, and a long list wraps onto a second line. The Home Assistant / MQTT sensor and `/api/summary` still report the hottest GPU (`temp_max_c`), and Prometheus still has one `gpu_temperature_celsius` per GPU.

## 2.1.0

### Added
- **CPU stats next to the GPU ones.** Each card now has a CPU usage bar styled like the GPU bar, with RAM and the CPU temperature under it. The expanded card shows the CPU model, cores and threads, clock, temperature, load average, a total usage bar and one bar per core; detail windows get a CPU tile with a usage ring and a per-core strip. A CPU graph (usage and temperature) sits next to the GPU graphs, from 1 minute to 24 hours, and the hub keeps it in its on-disk history.
- Prometheus: `host_cpu_core_utilization_percent`, `host_cpu_temperature_celsius`, `host_cpu_clock_mhz`, `host_cpu_threads`, `host_load1`/`5`/`15`. `/api/summary` and MQTT: `cpu_temp_c`, `cpu_clock_mhz`, `load_1m`, with CPU temperature and load as Home Assistant sensors.

No new requirements: on Linux everything comes from `/proc` and `/sys` as the normal SSH user. On macOS the CPU shows usage, performance/efficiency cores and load; clock and temperature would need root there and are left out. CPU power is not measured.

## 2.0.2

### Fixed
- **A service kept showing its old version after an update.** A known service's version and model list were only read during the full scan (at connect, then every `GPUWATCH_RESCAN_HOURS`), so an updated InvokeAI, Plex, Jellyfin or Frigate, or a model server with a different model loaded, could show stale details for hours. They are now re-read as soon as the service comes back after a restart, and every 5 minutes otherwise, with a single request to an endpoint that service is known to have.

## 2.0.1

### Added
- The dashboard shows the running gpuwatch version next to its name in the toolbar. It follows the hub, so after an update an open page shows the new version within 15 seconds.

## 2.0.0

### Removed
- **The standalone agent mode and `install.sh`.** It served stats over HTTP with no login and open CORS headers, and the SSH hub replaced it in 1.1. `gpuwatch.py` now runs only as the hub (`--hub`) or, over SSH, as its collector. If the old service is still installed on a machine, remove it with the 1.x `install.sh --uninstall`.
- The hub's own `/stats` and `/history` endpoints, which only existed for agent mode.

### Fixed
- **Secrets in prefixed environment variables were not redacted.** `OPENAI_API_KEY=…`, `WANDB_API_KEY=…`, `AWS_SECRET_ACCESS_KEY=…` and similar showed up in the process table in full. Names ending in a secret-looking word are now redacted whatever their prefix, as is any `*_KEY=` assignment.
- A collector that stopped sending while its SSH session stayed up kept showing its last values as live, and `gpuwatch_up` stayed 1. It is now reported as stalled after 15 seconds and reconnected.
- A slow or silent HTTP client could hold a server thread indefinitely. Requests now time out after 20 seconds.
- Values of the wrong type from a machine could raise in `/metrics` and `/api/summary`.

### Added
- **Sign-ins survive a restart.** Sessions are kept in `data/sessions.json` (hashed), so an image update no longer signs everyone out. Changing `GPUWATCH_PASSWORD` still does.
- **24-hour history.** One-minute averages of utilization, memory, temperature, GPU power and tok/s are kept in `data/history.json`. The graph selector gains 1 hour, 6 hours and 24 hours.
- **Energy and efficiency.** A GPU energy counter per machine (kWh) and tok/s per watt, on the dashboard, in `/api/summary` (`energy_kwh`, `tps_per_watt`) and in `/metrics`.
- **Home Assistant over MQTT** with discovery (`GPUWATCH_MQTT_HOST` and friends): a device per machine with 15 sensors and a connectivity sensor.
- **Video encoder and decoder load** on NVIDIA GPUs.
- **Trust new host key** on a machine's card when its SSH host key changed, instead of editing `known_hosts` by hand.
- More Prometheus metrics: fan, clocks, power limit, PCIe throughput, encoder/decoder, per-process GPU memory, Frigate cameras and fps, loaded models, energy, efficiency, sample age and `gpuwatch_build_info`.
- `/api/summary` also reports `cpu_percent` and `ram_percent`.
- Unit tests (`tests/`), run in CI, with a fake `nvidia-smi`.
- CI: image vulnerability scan, Dependabot for Actions and the base image, a tag-matches-version check, and a GitHub release for every `v*` tag.

### Changed
- **Lighter NVIDIA collection.** GPU stats and `dmon` each come from one `nvidia-smi` process that runs in loop mode for the life of the session, instead of new processes every second. Only the short process-list query still runs per sample. Machines whose `nvidia-smi` can't loop fall back to the old behaviour automatically.
- Password hashing uses 600,000 PBKDF2 iterations (was 310,000). Existing hashes are upgraded at startup or at the next sign-in.
- `nvidia-smi dmon` columns are read from its header, so drivers that add columns (`jpg`, `ofa`) no longer shift PCIe readings.

## 1.1.1

- Scan for model servers once, then only check known services.
- Reload the dashboard when a sign-in proxy's session expires.
- Detail windows: resize from any edge, refresh only what changed.

## 1.1.0

- First public release: agentless hub over SSH, floating detail windows, serving metrics (prefill, TTFT, KV cache), Prometheus and Homepage endpoints.
