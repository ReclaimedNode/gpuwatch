# Security

gpuwatch is meant for a **trusted home or lab LAN**. It has its own login, but don't expose it to the internet. If you need remote access, put it behind a VPN or an access-controlled reverse proxy.

## Threat model and protections

| Area | What gpuwatch does |
|---|---|
| Access | Every page and API needs a sign-in. The password is stored only as a salted PBKDF2-SHA256 hash (600,000 iterations; `data/auth.json`, mode 600; hashes from older versions are upgraded at the next sign-in). Sessions are 256-bit random tokens in an `HttpOnly; SameSite=Strict` cookie (also `Secure` behind HTTPS). They survive a restart, but only their SHA-256 is written to disk (`data/sessions.json`), so that file can't be used to sign in. Changing the password signs everyone out. Sign-in tries are limited before the password is even looked at: 5 per client address and then one every 3 seconds, and 10 for everyone together and then one a second; more than that is refused at once. The example passphrase from `.env.example` is never accepted. The server works on at most 128 requests at a time (48 per client address), and a client that sends its request too slowly is dropped. Nothing tells a visitor who has not signed in which version runs. |
| Machine integrations | `/metrics` and `/api/summary` also accept a read-only API token (`Authorization: Bearer …`). It can't change anything. |
| Changes / CSRF | Changing the machine list or forgetting a host key needs a session, a custom `X-Gpuwatch` header and a same-origin `Origin`. No CORS headers are sent. |
| Browser | Strict Content-Security-Policy: only the dashboard's own script, pinned by SHA-256 (no `unsafe-inline` scripts), no outside connections, no framing. Also `nosniff`, `X-Frame-Options: DENY`, `same-origin` referrers, and HSTS behind HTTPS. |
| Data from machines | Treated as untrusted: type-checked and HTML-escaped before display, size-limited per line. Secrets in process command lines are redacted on the machine before anything is sent: flags and environment assignments whose name ends in a secret-looking word (`--api-key`, `--hf-token`, `OPENAI_API_KEY=`, `AWS_SECRET_ACCESS_KEY=`, any `*_KEY=`, passwords, bearer tokens) and URL credentials such as `rtsp://user:pass@…`. This is pattern matching, so a secret passed under an unusual name can still show; prefer key files or environment files over command-line secrets. |
| SSH | Targets are strictly validated (user, host, port; nothing option-like). ssh runs with `-F /dev/null`, `--` before the host, `BatchMode`, and forwarding, agent, proxy and local commands disabled. Host keys are pinned on first use; a changed key stops the connection until someone signed in chooses **Trust new host key** for that machine. ssh is started without the hub's `GPUWATCH_*` settings (password, tokens) in its environment. |
| Pinned services | Can only point at `localhost` / `127.0.0.1` / `[::1]` on that machine (no fetching other hosts through it). Redirects are not followed, so a service can't send the collector, or a pinned API key, to another host. API keys are stored on the hub (mode 600) and never sent back to the browser. |
| ntfy (optional) | Off unless `GPUWATCH_NTFY_URL` is set. The hub sends machine names, readings and connection errors to that server only and follows no redirects. The topic and token are never sent to the browser. On a public server the topic name is the only protection, so pick one that can't be guessed. |
| MQTT (optional) | Off unless `GPUWATCH_MQTT_HOST` is set. The hub only publishes (summaries and Home Assistant discovery); it subscribes to nothing and takes no commands from the broker. Without `GPUWATCH_MQTT_TLS=1` the broker password and the data cross the network unencrypted. |
| Container | Runs as `nobody`, read-only root filesystem, all capabilities dropped except those needed to hand `/data` over at start, `no-new-privileges`, memory and process limits. |

## Recommended setup on each machine

- Authorize the hub's key with the line shown under **Manage machines**. It uses `from="<hub IP>"`, `restrict` and a forced `command=`, so the key only works from the hub, can't forward ports or open a terminal, and can only start `python3` reading the collector from the hub. That last part matters: see the first known limitation.
- The line shown also allows `172.16.0.0/12` in `from=`, which is where the hub connects from when it runs in Docker on the machine itself. On every other machine you can delete that part, and should if your LAN uses 172.16-31.x.x addresses.
- Use a dedicated, non-admin account (e.g. `gpuwatch`) rather than your own.
- On macOS, the optional sudo rule allows only the exact `powermetrics` command gpuwatch runs. Don't grant `/usr/bin/powermetrics` with arbitrary arguments: it can write files as root.

## Known limitations

- **Whoever holds the hub's SSH private key (`data/ssh/id_ed25519`), or takes over the hub, can run their own Python code on every machine you authorized, as the account the key is authorized for.** gpuwatch has no agent installed on the machines: the hub sends the collector over SSH each time and the machine runs what it is sent. The forced command and `from=` narrow who can do that and from where, not what the code does. So: a dedicated account with no sudo and no access to anything you care about on every machine (never `root`, never your own login), and treat `data/` like any credential.
- The password in `.env` or the container environment is readable by anyone with Docker or host admin access. gpuwatch itself stores only the hash.
- Plain HTTP on port 9180 sends the password unencrypted on your LAN. Prefer an HTTPS reverse proxy.
- Anyone who can read the MQTT broker's topics sees machine names, loaded model names and load figures (never command lines or keys).
- The unauthenticated agent mode of 1.x is gone as of 2.0. A machine still running the old `install.sh` service keeps answering on port 9180 without a login until you uninstall it.

## Reporting a vulnerability

Please open a private security advisory on this repository (**Security → Report a vulnerability**) rather than a public issue.
