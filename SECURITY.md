# Security

gpuwatch is meant for a **trusted home or lab LAN**. It has its own login, but don't expose it to the internet. If you need remote access, put it behind a VPN or an access-controlled reverse proxy.

## Threat model and protections

| Area | What gpuwatch does |
|---|---|
| Access | Every page and API needs a sign-in. The password is stored only as a salted PBKDF2-SHA256 hash (600,000 iterations; `data/auth.json`, mode 600; hashes from older versions are upgraded at the next sign-in). Sessions are 256-bit random tokens in an `HttpOnly; SameSite=Strict` cookie (also `Secure` behind HTTPS). They survive a restart, but only their SHA-256 is written to disk (`data/sessions.json`), so that file can't be used to sign in. Changing the password signs everyone out. The example passphrase from `.env.example` is never accepted, and one under 12 characters gets a warning in the log. |
| Password guessing | Sign-in tries are counted before the password is looked at: 5 per client address and then one every 3 seconds, and 10 for everyone together and then one a second. One over that is refused at once (HTTP 429), so guessing is impractical and a flood of tries can't tie up the server. Behind a reverse proxy every visitor arrives from the proxy's address; name it in `GPUWATCH_TRUSTED_PROXY` and tries are counted per visitor from its `X-Forwarded-For`. That header is believed from no other address. |
| Overload | The server works on at most 128 requests at a time, 48 per client address; one more is closed without getting a thread. At most two password hashes are computed at once. A client that sends its request too slowly is dropped. A machine can't flood the hub either: its lines are size-limited. |
| What a visitor learns | Nothing before signing in: no version in the `Server` header or on the login page. |
| Machine integrations | `/metrics`, `/api/summary` and `/collector.py` also accept a read-only API token (`Authorization: Bearer …`). It can't change anything. |
| Changes / CSRF | Changing the machine list or forgetting a host key needs a session, a custom `X-Gpuwatch` header and a same-origin `Origin`. No CORS headers are sent. |
| Browser | Strict Content-Security-Policy: only the dashboard's own script, pinned by SHA-256 (no `unsafe-inline` scripts), no outside connections, no framing. Also `nosniff`, `X-Frame-Options: DENY`, `same-origin` referrers, and HSTS behind HTTPS. |
| Data from machines | Treated as untrusted: type-checked and HTML-escaped before display, size-limited per line. Secrets in process command lines are redacted on the machine before anything is sent: flags and environment assignments whose name ends in a secret-looking word (`--api-key`, `--hf-token`, `OPENAI_API_KEY=`, `AWS_SECRET_ACCESS_KEY=`, any `*_KEY=`, passwords, passphrases, `--pass`, `sshpass -p`), `Authorization:` headers of any scheme, `-u user:password`, and URL credentials such as `rtsp://user:pass@…`. This is pattern matching, so a secret passed under an unusual name can still show; prefer key files or environment files over command-line secrets. |
| SSH | Targets are strictly validated (user, host, port; nothing option-like). ssh runs with `-F /dev/null`, `--` before the host, `BatchMode`, key authentication only, and forwarding, agent, proxy and local commands disabled. Host keys are pinned on first use and a server can't add more (`UpdateHostKeys=no`); a changed key stops the connection until someone signed in chooses **Trust new host key** for that machine. ssh is started without the hub's `GPUWATCH_*` settings (password, tokens) in its environment. |
| The collector on each machine | Two ways, chosen per machine under **Manage machines**. **Locked:** a copy of the collector is kept on the machine (downloaded from the hub and checked against the hub's SHA-256 before it is used) and the key's forced command starts that copy. What the hub sends over SSH is then read only for the list of pinned services and is never run. **Not locked (the default):** nothing is installed; the forced command is `python3 -`, which runs the collector the hub sends. See the first known limitation. |
| Pinned services | Can only point at `localhost` / `127.0.0.1` / `[::1]` on that machine (no fetching other hosts through it). Redirects are not followed, so a service can't send the collector, or a pinned API key, to another host. API keys are stored on the hub (mode 600) and never sent back to the browser. |
| ntfy (optional) | Off unless `GPUWATCH_NTFY_URL` is set. The hub sends machine names, readings and connection errors to that server only and follows no redirects. The topic and token are never sent to the browser. On a public server the topic name is the only protection, so pick one that can't be guessed. |
| MQTT (optional) | Off unless `GPUWATCH_MQTT_HOST` is set. The hub only publishes (summaries and Home Assistant discovery); it subscribes to nothing and takes no commands from the broker. Without `GPUWATCH_MQTT_TLS=1` the broker password and the data cross the network unencrypted. |
| Container | Runs as `nobody`, read-only root filesystem, all capabilities dropped except those needed to hand `/data` over at start (which does not follow symbolic links), `no-new-privileges`, memory and process limits. Everything the hub writes is created for its own user only (`umask 077`). |
| Build | The image is built from a base image pinned by digest, with Alpine's security updates applied, and is scanned on every build; a known vulnerability of high or critical severity that has a fix fails the build. Every GitHub Action is pinned to a commit, and the checkout token is not left in the working copy. Dependabot keeps the pins current. |

## Recommended setup on each machine

- **Tick Locked** under **Manage machines** and run the command it shows. The hub's key can then only start the collector that is on the machine. After a gpuwatch update, the dashboard marks machines whose copy is older; they keep working, and running the command again updates them.
- Use a dedicated, non-admin account (e.g. `gpuwatch`) rather than your own. Without Locked this is what limits the damage, so it matters most there.
- The key line uses `from="<hub IP>"`, `restrict` and a forced `command=`, so the key only works from the hub and can't forward ports or open a terminal. Set `GPUWATCH_HUB_IP`, or the line has no `from=`.
- Tick "this machine is the one the hub runs on" only on that machine. It adds `172.16.0.0/12` to `from=`, which is where Docker connects from. Lines installed by gpuwatch 2.5 and older have that range on every machine: run the command again to drop it, above all if your LAN uses 172.16-31.x.x addresses.
- On macOS, the optional sudo rule allows only the exact `powermetrics` command gpuwatch runs. Don't grant `/usr/bin/powermetrics` with arbitrary arguments: it can write files as root.

## Known limitations

- **Without Locked, whoever holds the hub's SSH private key (`data/ssh/id_ed25519`), or takes over the hub, can run their own Python code on that machine as the account the key is authorized for.** The hub sends the collector over SSH each time and the machine runs what it is sent; the forced command and `from=` narrow who can do that and from where, not what the code does. With Locked the same key only starts the installed collector.
- A locked collector's file belongs to the account that runs it. Something else running as that account could replace it; the hub's key cannot.
- With Locked, the hub is still trusted at the moment you run the install command: the copy comes from it.
- Protect and back up `data/` like any credential: it holds the SSH key, the pinned services' API keys and the password hash.
- The password in `.env` or the container environment is readable by anyone with Docker or host admin access. gpuwatch itself stores only the hash.
- Plain HTTP on port 9180 sends the password and the session cookie unencrypted on your LAN. Prefer an HTTPS reverse proxy.
- The sign-in limits can be used to keep others from signing in for as long as someone keeps sending tries (people already signed in are not affected). That is the price of making guessing impractical.
- Anyone who can read the MQTT broker's topics sees machine names, loaded model names and load figures (never command lines or keys).
- The unauthenticated agent mode of 1.x is gone as of 2.0. A machine still running the old `install.sh` service keeps answering on port 9180 without a login until you uninstall it.

## Reporting a vulnerability

Please open a private security advisory on this repository (**Security → Report a vulnerability**) rather than a public issue.
