# rebootproof

**Will your server survive a reboot?** A read-only check for the quiet problems that take a Docker host down later, each with a one-line fix.

![rebootproof checking a sample Docker host, then the same findings as JSON and exit code 1](assets/demo.gif)

```
$ sudo rebootproof --backup-path /srv
rebootproof 1.0.0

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
