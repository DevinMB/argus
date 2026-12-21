# Argus

**Keep a homelab watched, patched and deployed, from one container.**

Argus watches your services, tracks your hosts, installs OS updates once a recent backup exists, and deploys Docker Compose stacks from git. One server container and a small Go companion per host handle day-to-day homelab operations without Prometheus, Grafana, Alertmanager or Ansible. No config files unless you want them.

![The Argus Overview page: the sentinel eye in the status ring, host and alert meters, the unified needs-attention list, and suggested services to watch](docs/screenshots/home.png)

## Why Argus

A homelab starts as a weekend project and ends up running things people rely on: the photo library, the password manager, the lights, the family's media. Every app, container and host needs security updates, all the time. Done by hand, that is hours of careful, repetitive work each week, so it slips. Attackers look for hosts that sit weeks behind: flaws are often used in real attacks within days of their fix coming out.

Turning on automatic updates is not the answer on its own. An update that breaks a host with no way back is how people lose a weekend, or their data, and then turn updates off again.

Argus does the job the way a careful IT team would, without the team:

- **Nothing is patched without a way back.** A host is updated only when it has a recent backup or ZFS snapshot to return to, one host at a time. After a Proxmox server reboots, Argus checks that its guests come back up. A stack deployed from git that does not come up healthy is rolled back on its own.
- **Dangerous fixes do not wait.** A fix for a flaw listed as actively exploited by CISA, or rated critical by CVSS, goes in that same night instead of waiting for the weekly window. You can require overnight score-based installs to be network-reachable, letting local flaws wait for the weekly run.
- **You hear about it only when you are needed.** Argus checks every service every minute and gathers every check, host, disk, container, deploy and app issue into one Overview. Your phone gets a message when something that alerts you goes down, a disk passes 90%, a run fails, or a decision is yours.

It is named for the hundred-eyed giant of Greek myth, who never slept with all his eyes at once.

## What it does

- **Watches your services.** Checks anything with a URL, a port or an address every minute, and alerts you on Telegram (or exports `/metrics` for Prometheus). Suggests checks for published container ports and lets you pause checks you already know are down.
- **Knows your hosts.** One command adds a Linux host (`amd64` or `arm64`), or add Proxmox guests straight from their server. Argus shows containers, disks, failed units, reboot state and pending updates, with each CVE's CVSS score and attack vector (`remote`, `local`, `LAN`).
- **Patches safely.** Set a weekly patch window and safety net per host: Proxmox vzdump backups read automatically, a reporting backup job, or a ZFS root snapshot. You can also patch several hosts at once from **Hosts, Patching**. Proxmox servers update one at a time only when every guest has a recent backup.
- **Deploys from git.** Keep Compose stacks in a private GitHub repo (or a local folder). A merge deploys them, an unhealthy start rolls back, and unused older stack images are removed automatically while keeping the previous one for rollback. Stacks already running move in with one button.
- **Follows your apps.** Connect GitHub on **Apps** to track each repo from Dependabot pull request through CI, Trivy scan, GHCR build and deploy. Argus can open a least-privilege CI/CD pipeline pull request for repos that lack one, merging passing patch and minor updates while holding majors for you.
- **Updates and backs up itself.** Press **Update Argus** in **Settings** to pull a new release with automatic rollback; companions update themselves from signed builds. Export one encrypted backup of all settings, secrets and hosts, or use **Leave Argus** to hand stacks back as plain Compose folders with containers still running.
- **Guides you in.** A new install opens on a short checklist that takes you from nothing to your first host watched, patched and deploying.

## A look around

**Every host on one page**, with what needs a look on each, its patch window, and when it last reported. Each tag links to its cause, and larger labs get search and quick filters.

![Hosts: three hosts, with tags for a container that is down, a full disk, an urgent security fix, and each host's patch day](docs/screenshots/hosts.png)

**One host:** its disks and pending updates. Every pending CVE carries its CVSS score and attack vector (`remote`, `local` or `LAN`), high scores stay amber, and critical or exploited flaws stand out in red.

![One host: its disks and pending security updates, each CVE with its CVSS score and attack vector, and one fix marked as being exploited](docs/screenshots/host.png)

**Urgent fixes do not wait for the weekly window.** A host's Patching tab shows its schedule, its safety net, and what Argus installs tonight and why.

![A host's Patching tab: all updates on Tuesdays at 03:00, and an urgent fix for sudo that Argus installs tonight](docs/screenshots/host-patching.png)

**You set the rules:** patch several hosts at once, and set each host's window and safety net. Choose which flaws install the same night, including whether local flaws wait for the weekly window.

![Hosts, Patching: bulk patching, each host's schedule and safety net, and the urgent security fix rules including the network-reachable toggle](docs/screenshots/patching.png)

**Containers**, with a badge whenever a public registry serves a newer image under the tag a running container uses.

![A host's Containers tab: five containers, one marked "newer image out"](docs/screenshots/containers.png)

**On a phone**, Argus stays the same app rather than a cut-down dashboard.

<img src="docs/screenshots/phone.png" width="320" alt="The Hosts page on a phone">

## Built to be safe by default

Argus can patch and deploy to your hosts, so the defaults are strict:

- **Hardened container.** Runs as non-root user `10001` with a read-only root filesystem, `no-new-privileges`, `cap_drop: [ALL]` (keeping only `NET_RAW` for ping checks), multi-arch Trivy scans and SLSA build provenance.
- **Nothing listens on your hosts.** Companions only make outbound HTTPS calls, pin Argus's TLS public key, and verify every reply with Argus's ed25519 signing key. Argus never gets the Docker socket.
- **Each host enforces its own allowlist.** `/etc/argus-companion/policy.json` refuses privileged containers, the Docker socket, host namespaces, unapproved bind roots and unknown Compose keys, whatever the server sends. Monitoring-only installs never patch or deploy.
- **Locked down on the LAN.** HTTPS and sign-in are on by default, passwords use Argon2, and secrets are encrypted with AES-256-GCM. See [security.md](docs/security.md) for the full security model.

## Quick start

```yaml
# compose.yml
services:
  argus:
    image: ghcr.io/devinmb/argus:1
    user: "10001:10001"
    ports: ["8443:8080"]
    volumes: [argus-data:/data]
    cap_drop: [ALL]
    cap_add: [NET_RAW]   # for ping checks
    security_opt: [no-new-privileges:true]
    read_only: true
    tmpfs: [/tmp]
    restart: unless-stopped
volumes:
  argus-data:
```

```bash
docker compose up -d
docker compose logs argus | grep -E "Setup code|fingerprint"
```

Argus runs on `amd64` or `arm64` (a Raspberry Pi 4 or 5 is fine) with 1 core and 512 MB of memory. Measured with 18 hosts, it uses about 150 MB. See [install.md](docs/install.md) for reverse proxies, custom certificates, upgrading and removal.

Open **https://your-host:8443**. Argus makes its own certificate, so the browser warns once (compare its SHA-256 fingerprint against the log line above). Enter the setup code and choose a password, then follow the checklist. Want to look around first? [`scripts/demo.py`](scripts/demo.py) fills a fresh install with the made-up homelab shown in these screenshots.

## Learn more

- [Install](docs/install.md): requirements, first sign-in, HTTPS and reverse proxies, environment variables, upgrading, removing Argus.
- [Guide](docs/guide.md): checks, alerts, hosts, patching, Apps and GitHub pipelines, deploys, usage diary, backing up Argus.
- [Config](docs/config.md): every field of `argus.yml`, for people who prefer files.
- [Security](docs/security.md): what Argus holds, how it is protected, and what a companion can and cannot do.
- [How Argus is built](docs/design.md) and [developing Argus](docs/develop.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
