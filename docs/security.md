# Security

Argus can change your hosts: it patches them and deploys to them. This page says what it holds, how that is protected, and where the limits are. If you find a hole, report it privately through GitHub's **Report a vulnerability** on this repo, not in an issue.

## What Argus holds

- The admin password, hashed with Argon2.
- Secrets: the Telegram bot token, the GitHub App's private key or a pasted token, the deploy repo's write token, a registry read token, each stack's `.env` values, and Argus's own signing key. They are encrypted with AES-256-GCM under a key Argus makes on first start and keeps in its data volume, beside the database, so a copy of the database alone reveals nothing. The UI and API only ever say whether a secret is set.
- Each host's token, as a SHA-256 hash only.

## The web UI

- HTTPS from the first start. A fresh install can only be claimed with the setup code from its log.
- Viewing needs the password by default, because the pages list each host's address and unpatched CVEs. One switch on the Settings, Account page opens viewing to your network (for a wall display, say); installs set up before 1.3 keep the choice they had, which was open. `/metrics` (check status and summary gauges for Prometheus, with no secrets or CVE lists) and the timers' heartbeat endpoints stay open. Changing anything always needs the password.
- Every change needs the session's CSRF token; the session cookie is HttpOnly, SameSite=Strict, and Secure whenever HTTPS is on (set `ARGUS_SECURE_COOKIE=on` when terminating TLS at a reverse proxy with `ARGUS_TLS=off`). Failed sign-ins are limited per address and overall; an address that signed in within the last 14 days is spared the overall limit, so guesses from elsewhere cannot lock you out.
- A Content-Security-Policy allows only Argus's own scripts and styles, and no framing.
- Exporting or restoring a backup (Settings, Account) asks for the current admin password again.
- The usage diary is off by default. While on, it keeps routes, answers and timings, never a request body; a validation error is kept as the field and the rule, never the value. Its read token is stored as a hash, reads the diary and nothing else, and cannot write to it.

## Argus's own code

- Every pull request and every push to `main` runs pip-audit and `npm audit` on what ships, govulncheck on the companion and the Go release it is built with, and CodeQL on the Python, JavaScript and Go. The checks run weekly too, since new advisories arrive without any change.
- Images are pushed by a job of their own after both `amd64` and `arm64` builds pass Trivy scanning, and carry SLSA build provenance attestations. The jobs that build and test the code, a Dependabot update's included, cannot push.
- The Argus container drops privileges to non-root user `10001` (migrating existing root-owned `/data` volumes automatically on upgrade), mounts `/app` read-only, and runs in [examples/compose.yml](../examples/compose.yml) with `read_only: true`, `no-new-privileges`, and only `NET_RAW` for ping checks.
- Dependabot waits 14 days before offering a new release, and GitHub Actions are pinned to commits.

## Companions

- **Nothing listens on a host.** The companion only calls Argus over HTTPS. With Argus's self-signed certificate, the install command pins Argus's public key, so a proxy or a wrong DNS entry cannot impersonate Argus; behind a reverse proxy with a CA-signed certificate, the companion verifies that certificate against the host's system CAs instead.
- **Every reply is signed** with Argus's ed25519 key, which the companion pinned at enrollment; the signature covers the host's id and a fresh nonce, so a reply cannot be replayed or sent to another host.
- **The host decides what it will run.** `/etc/argus-companion/policy.json` on each host refuses, whatever Argus says: privileged containers, the host's or another container's network, PID, IPC or user namespace, the Docker socket, devices, capabilities beyond a short list, unconfined or non-default AppArmor/SELinux/seccomp `security_opt`, and host files from outside `/srv`, `/opt`, `/mnt`, `/media` or the stack's own folder, however a stack reaches them: a bind mount, a symlink, a named volume with non-allowlisted `driver_opts`, a secret, config, `env_file` or `label_file` read from a file. Only Compose keys the companion knows pass; a newer one (`use_api_socket`, `provider`) or one that reaches the host another way (`build`, `volumes_from`, `device_cgroup_rules`) is refused until the host's `allowed_keys` names it. Network shares (NFS, CIFS volumes) stay allowed. Changing the policy takes someone on the host. A file that does not parse refuses everything.
- **Old images.** After a healthy deploy, the companion asks Docker to remove images of that stack's repositories that no container uses, other than the ones the stack ran just before. It never forces a removal and never touches images of other repositories.
- **Self-update is signed and pinned.** A companion replaces itself only with the build whose sha256 Argus put in its signed reply, downloaded over the pinned connection, and verifies the new binary runs before swapping it in. A monitoring-only host never does, and `"manual_updates": true` in the host's policy turns it off (set this if you want a host's policy to stay independent of a compromised Argus server).
- **Adding Argus to a Proxmox guest** (Add Argus on a guest row) has the server's companion run the install in that guest, as root, with `pct exec` or the QEMU guest agent. Argus sends only the VMID, the guest type, its own address, key pin and a one-time code; the companion checks each against a strict pattern and builds the command itself, so a reply cannot carry other commands. It installs curl when missing and nothing else. Root on a Proxmox server already reaches every guest, so this is a new path, not new power. A monitoring-only server never does it, and `"no_guest_installs": true` in the server's policy turns it off.
- **Updating Argus** (Settings, Update Argus) is done by the companion on Argus's own machine, never by Argus: Argus does not get the Docker socket. The signed reply names only a request id, an image and a Compose project; the companion refreshes that project only if it already runs that very image (so the request cannot restart anything else), pulls, recreates it, waits for Argus's health check and re-tags the previous image if the new Argus is not healthy. `"no_argus_updates": true` in that host's policy turns it off.
- **Monitoring only** is chosen at install, on the host; such a host never deploys, patches or shares files, whatever Argus says.
- The service runs with `ProtectSystem=strict` (and `ProtectHome=yes` unless a configured bind root sits under `/home` or `/root`), writing only its own folder and allowed deploy roots. Monitoring-only installs grant no `ReadWritePaths`. Package updates run in a separate transient unit started for each patch run.
- An urgent security run (a fix for an exploited or critical flaw, installed the same night) names its packages, and the companion installs only the names it reports as pending security updates itself. Argus cannot use it to install anything else.
- To know which fixes are urgent, Argus itself asks public sources that need no account: CISA's list of exploited vulnerabilities, cve.org for the record of each CVE your hosts or watched repos report, and osv.dev for advisories matching package names and versions parsed from watched repos' lockfiles (`Cargo.lock`, `package-lock.json`, `go.sum`, pinned `requirements.txt`). Those requests carry only CVE ids or third-party package names and versions, never your code or host details. Companions make no such requests.
- To know when a container runs an older image than its tag now points at, Argus asks the image's registry for that tag's current digest, without an account and without pulling anything. Only well-known public registries are asked (Docker Hub, ghcr.io, quay.io, lscr.io, gcr.io, mcr.microsoft.com, public.ecr.aws, registry.gitlab.com, codeberg.org, docker.elastic.co, registry.k8s.io): an image from any other registry, a private image, and one pinned by digest are left alone. The request carries the image's name and tag, as a pull would.
- Removing a host in Argus stops its token at once.

## Deploys and adopting stacks

- Stack secrets reach only the host whose list names the stack, inside the signed reply, and are written to a `.env` readable by root only.
- A registry credential comes with a deploy only when one is due, is used for that pull, and is deleted with the temporary Docker config.
- Adopting a running stack: Argus names the project only. The companion finds its folder and compose files from Docker's labels, checks that the folder is inside its allowed `bind_roots` (never `/etc/argus-companion` or Argus's own state directory), and reads only plain files inside that folder (no symlinks, 512 KB at most). It later deploys in place only into folders it collected itself and its policy allows. `.env` values never reach git; a compose file with a secret written into it is refused until the secret moves to `.env`.
- **The app pipeline holds as little as it can.** In the `ci.yml` Argus writes, the jobs that build and test a pull request's code hold `contents: read` only; a separate push job holds `packages: write` on the default branch after tests pass, and only the Dependabot gate, which runs none of that code, may merge. Checkout leaves no token in `.git` for a build to find, and the `dependabot.yml` Argus writes waits 7 days before offering a new release (security updates do not wait), the time a hijacked package usually takes to be found and pulled.

## GitHub

- The GitHub App Argus makes starts read-only everywhere. Routine polling tokens always request read-only permissions, even if you later grant temporary write permissions (`Contents`, `Pull requests`, `Workflows`) on GitHub so Argus can open pipeline pull requests. Pipeline PRs mint a write token for one repo at a time, and you can set those permissions back to Read-only when done.
- Writing to git (tag bumps, adopting a stack, saving the config to a repo) uses a separate fine-grained token you give for those repos only. Argus checks it can push before keeping it, and commits only as fast-forwards.
- Argus polls; nothing needs to reach it from the internet.

## Limits

- **Argus's admin can change every host** it deploys to or patches, within each host's policy. Treat the admin password like a root password, and keep Argus off the internet.
- The data volume holds the key to every secret: back it up (or take an export) and keep the copy somewhere other than the machine Argus runs on.
- With viewing opened to your network (Settings, Account), anyone on it sees host names, addresses, containers and unpatched CVEs. New installs require sign-in to view.
- The companion runs as root, because Docker and package managers need it. Its policy limits what Argus can make it do; it cannot limit a person who already has root on that host.
