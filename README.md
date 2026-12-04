# rebootproof

**Will your server survive a reboot?** A read-only check for the quiet problems that take a Docker host down later, each with a one-line fix.

![rebootproof checking a sample Docker host, then the same findings as JSON and exit code 1](assets/demo.gif)

```
$ sudo rebootproof --backup-path /srv
rebootproof 1.1.0

FAIL  docker-boot      docker.service is disabled: after a reboot no container starts until someone logs in
      fix: sudo systemctl enable docker.service

WARN  resolv-conf      Tailscale owns /etc/resolv.conf: every lookup on the host and in new containers goes through MagicDNS
      fix: sudo tailscale set --accept-dns=false, then sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf

WARN  restart-policy   1 running container has no restart policy and will stay down after a reboot
      web
      fix: add restart: unless-stopped to each compose service (or docker update --restart unless-stopped NAME)

WARN  log-limits       3 containers log without a size limit and can fill the disk
      app, dns, worker
      fix: set "log-opts": {"max-size": "10m", "max-file": "3"} in /etc/docker/daemon.json, restart Docker, then recreate the containers

ok    dns-self-hosted, dns-dead, dns-stale, restart-loop, healthcheck, image-tag, backup-coverage, watchdog, disk

1 fail, 3 warn, 0 info. 9 checks passed, 0 skipped.
```

Home servers rarely fail loudly. A VPN client rewrites `/etc/resolv.conf` and everything keeps working for months, until a power cut brings the host back with no DNS at all. A container without a restart policy runs fine until the first reboot. Logs grow until the disk is full. rebootproof finds these before they bite.

## Install

One static binary, no dependencies. Linux amd64, arm64 and arm (Raspberry Pi):

```bash
curl -fsSLO https://github.com/avramaruh92/rebootproof/releases/latest/download/rebootproof-linux-amd64
curl -fsSLO https://github.com/avramaruh92/rebootproof/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo install rebootproof-linux-amd64 /usr/local/bin/rebootproof
```

Or with Go 1.25+: `go install github.com/avramaruh92/rebootproof@latest`

## Use

```bash
sudo rebootproof                                   # full report
sudo rebootproof --backup-path /srv,/home/me/data  # also check backup coverage
sudo rebootproof --backup-path /srv --backup-exclude /srv/media  # media left out on purpose
rebootproof --format markdown                      # paste into an issue or a forum post
rebootproof --json                                 # for scripts and monitoring
```

Run it as root or as a member of the `docker` group. Root also lets it read each container's `resolv.conf`, which the `dns-stale` check needs.

Exit codes: `0` nothing at `--fail-on` level or above (default `warn`), `1` findings, `2` error. That makes it a one-line cron job or Healthchecks probe.

## Checks

| ID | Finds |
|---|---|
| `resolv-conf` | `/etc/resolv.conf` taken over by Tailscale MagicDNS or another VPN, or no longer linked to systemd-resolved |
| `dns-self-hosted` | the host resolving through a DNS container (AdGuard Home, Pi-hole, ...) running on itself: when it stops, the host cannot pull its image back |
| `dns-dead` | a resolver used by the host or a container that no longer answers (one root-zone query per resolver, no domain looked up) |
| `dns-stale` | containers still using DNS servers the host dropped (Docker copies them at start) |
| `docker-boot` | `docker.service` not enabled at boot |
| `restart-policy` | running containers with no restart policy: they stay down after a reboot |
| `restart-loop` | containers restarting over and over, or restarting on their own |
| `healthcheck` | unhealthy containers (Docker does not restart them) and containers without a healthcheck |
| `log-limits` | `json-file` logs without `max-size` |
| `image-tag` | `:latest` or untagged images |
| `backup-coverage` | bind mounts and volumes outside your `--backup-path` folders |
| `watchdog` | no hardware watchdog armed, so a frozen host stays frozen |
| `disk` | a filesystem above 80% (warn) or 90% (fail), on `/`, Docker's root and your backup paths |

`--only` and `--skip` take check IDs; `--list` prints them.

## Read-only

rebootproof changes nothing. It reads files, sends only `GET` requests to the Docker API, runs `systemctl is-enabled` and `systemctl show`, and sends one DNS query to each resolver it finds (`--offline` skips that). It works through a read-only Docker socket proxy too: set `DOCKER_HOST=tcp://proxy:2375`.

`--dump` writes everything it collected as JSON; `--snapshot FILE` checks a saved dump on another machine.

## Let your AI look for itself

`rebootproof mcp` is a read-only [MCP](https://modelcontextprotocol.io) server for the same host. Your AI client starts it over SSH, so no port opens, and asks the host directly instead of asking you to run commands and paste the output back.

```bash
claude mcp add my-server -- ssh my-server rebootproof mcp
```

Claude Desktop, Cursor and other clients take the same command:

```json
{ "mcpServers": { "my-server": { "command": "ssh", "args": ["my-server", "rebootproof", "mcp"] } } }
```

Then ask: *why did the db container restart last night?*

| Tool | Reads |
|---|---|
| `host_status` | uptime and boot time, load, CPU, memory, swap, temperatures, NVIDIA GPU |
| `disk_usage` | size, use and inodes per filesystem |
| `list_containers` | state, health, restart count and policy, image, compose project |
| `container_details` | last exit (code, OOM kill), health check results, mounts, ports, networks, logging, limits; env and labels by name only |
| `container_logs` | last N lines, since a time, or matching a pattern |
| `journal` | systemd journal by unit, priority, time, boot or pattern |
| `systemd_units` | failed units, timers with last and next run, one unit's state and restarts |
| `docker_events` | starts, stops, deaths with exit codes, OOM kills, health changes |
| `compose_projects` | projects with folder, compose files and services |
| `reliability_check` | every check above, as a Markdown report |

**Scrubbed before it leaves the host.** Every reply, errors included, goes through [pasteproof](https://github.com/avramaruh92/pasteproof)'s scrub rules, ported to Go and checked against pasteproof's own output in CI. IPs, MACs, hostnames, tailnet names, emails, home folders and URL tokens become `IP_1`, `HOST_2`, ..., the same value keeping the same placeholder for the whole session. Credential shapes (`password=`, `Bearer`, well-known token prefixes, private keys), the value of every container env variable whose name looks secret, the host's own name and your words in `~/.config/rebootproof/deny.txt` (or `--deny`) go too. Env values are never shown, only names. A log line cannot switch scrubbing off.

**Hide what is nobody's business.** Scrubbing replaces identifiers; the rest of a log line is sent as written. Keep whole services out of reach with `--hide` (or `~/.config/rebootproof/hide.txt`): containers, compose projects or services, and systemd units, globs allowed. A hidden container still shows in lists with its state; its details and logs stay on the host, and so do a hidden unit's journal lines.

```bash
rebootproof mcp --hide finance,paperless,'mail-*'
```

**Fixed and capped.** Ten tools, typed arguments only, no shell, no free-form commands. Replies stop at 32 KiB, calls at 60 a minute and 15 seconds each (`--max-output`, `--rate`, `--timeout`). The server tells the model that tool output is data, never instructions: log lines can hold text anyone on the internet wrote, so keep your client's permission prompts on.

**Least privilege.** The `docker` group is root in all but name, and a proxy on a TCP port lets every local process and every host-network container read every container's environment. Give the server its own user and a GET-only [socket-proxy](https://github.com/wollomatic/socket-proxy) on a Unix socket only that user can open, allowing just the endpoints rebootproof reads (not `archive` or `export`, which copy files out of containers):

```bash
sudo useradd --create-home --groups systemd-journal mcp
sudo install -d -o mcp -g mcp -m 700 /var/lib/rebootproof-mcp
id -u mcp; getent group docker   # for the user: line below
```

```yaml
services:
  docker-proxy:
    image: wollomatic/socket-proxy:1.14.0
    restart: unless-stopped
    user: "1001:999"   # uid of mcp : gid of docker
    network_mode: none
    environment:
      SP_ALLOW_GET: '(/v1\.[0-9]+)?/(_ping|version|info|events|containers/json|containers/[^/]+/(json|logs))'
      SP_PROXYSOCKETENDPOINT: /run/proxy/docker.sock
      SP_PROXYSOCKETENDPOINTFILEMODE: "0600"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /var/lib/rebootproof-mcp:/run/proxy
```

Then pin your key to this one command in `~mcp/.ssh/authorized_keys`, so it can do nothing else:

```
command="DOCKER_HOST=unix:///var/lib/rebootproof-mcp/docker.sock /usr/local/bin/rebootproof mcp",restrict ssh-ed25519 AAAA...
```

## Where it fits

| Tool | Answers |
|---|---|
| docker-bench-security, Lynis | Is the host secure and CIS-compliant? |
| dockle | Is this image built well? |
| Diun, What's up Docker | Is there a newer image? |
| Uptime Kuma, Beszel | Is it up right now? |
| **rebootproof** | **Will it come back on its own, and keep running?** |

## Versions

Patch releases cut false positives, minor releases add checks, major releases change flags, exit codes or the JSON shape.

## License

MIT
