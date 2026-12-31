<h1 align="center">
  <a href="https://serveros.com"><img alt="ServerOS daemon: the daemon on your servers" src=".github/assets/banner.webp" width="100%"></a>
</h1>

<p align="center">
  <a href="https://serveros.com">Website</a> ·
  <a href="https://github.com/serveroshq/panel">Panel</a> ·
  <a href="https://docs.serveros.com">Docs</a> ·
  <a href="https://serveros.com/roadmap">Roadmap</a> ·
  <a href="https://discord.gg/serveros">Discord</a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/github/license/serveroshq/daemon?style=flat-square&labelColor=090915&color=4c5ee6"></a>
  <a href="https://github.com/serveroshq/daemon/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/serveroshq/daemon/ci.yml?branch=main&style=flat-square&labelColor=090915&label=CI"></a>
  <a href="https://github.com/serveroshq/daemon/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/serveroshq/daemon?include_prereleases&style=flat-square&labelColor=090915&color=4c5ee6&label=release"></a>
  <a href="https://discord.gg/serveros"><img alt="Discord" src="https://img.shields.io/badge/Discord-join%20us-4c5ee6?style=flat-square&labelColor=090915&logo=discord&logoColor=white"></a>
</p>

`serverosd` is the one thing ServerOS installs on a machine: a single static
binary that connects out to the panel, discovers what is already running,
adopts it without a restart, and does the deploying, backing up, and
watching on the panel's behalf.

## What it can and can't do

It runs as root, because installing and updating packages, editing firewall rules, and
driving systemd and Docker need root. It is not a remote shell: everything
it can do is a fixed, reviewed list in `crates/daemon-capability`, every
privileged action is written to `/var/log/serveros/actions.log` in plain
English before it happens, and the things it will never do (read
`/etc/shadow`, read SSH private keys, leave permitted directories, phone
anywhere but the panel and configured storage) are tests, not prose.

## Install

```
curl -fsSL https://serveros.com/install.sh | sudo bash -s -- --token=ENROL_TOKEN
```

The script downloads the binary, verifies its checksum, and runs
`serverosd enrol`, which prints every step. There is no inbound port: the
daemon dials the panel over TLS 1.3 on 443 with a certificate issued at
enrolment, and reconnects on its own.

A self-hosted panel on its own certificate (a home network with no public
domain) gives a longer command. It checks the panel's CA against the
SHA-256 in the command first, then `serverosd enrol --panel-ca` trusts only
that CA for the panel and keeps it in `/etc/serveros/panel-ca.crt`.

```
serverosd status        what the daemon is doing
serverosd inventory     a read-only scan of what is running here
serverosd doctor        checks, each with a fix
serverosd update        check for a release, or --to X to install one
serverosd disconnect    stop management; leave every service running
serverosd uninstall     remove ServerOS and print what went and what stayed
```

## Error reports

When the daemon crashes or logs an error, it sends a short report to
ServerOS (we use Sentry) so we can find and fix the bug. Reports are
scrubbed on the machine before they go: no hostname, IP addresses, users or
request data, and anything that looks like a token, key, password or env
value is replaced with `[redacted]`. No file contents are ever attached.
Each report carries the daemon's version and the machine id the panel gave
it at enrolment, nothing else that identifies the box.

Only our release builds report; a build from source sends nothing unless
you give it an address. To turn reports off, either:

```toml
[error_reports]
enabled = false
```

in `/etc/serveros/daemon.toml`, or `SERVEROS_ERROR_REPORTS=0` in the
service's environment (`systemctl edit serverosd`). You can also switch
them on or off for a machine from its machine policy in the panel. That
writes the same `enabled` setting and takes effect straight away, no
restart. `SERVEROS_ERROR_REPORTS=0` always wins: with it set, the reporting
code is never started and the panel can't turn it back on. To send reports to your own Sentry instead, set
`dsn = "https://..."` in the same section, or `SERVEROS_SENTRY_DSN`.
`serverosd debug sentry-test` sends one test report and tells you whether
it arrived. The gateway follows the same two environment variables.

## Building

```
make build          # debug build
make test           # the whole suite
make clippy         # lints, warnings denied
make linux-check    # type-check for Linux from macOS via Docker
make e2e-networks   # project networks and data copies on real WireGuard, in Docker
make e2e-deploys    # Docker installs and deploys (Dockerfile, Railpack, images), in Docker
make release        # static musl binaries in dist/ (needs cargo-zigbuild on macOS)
```

Release builds stamp the version, commit, channel, and the release public
key through environment variables (`SERVEROS_VERSION`, `SERVEROS_COMMIT`,
`SERVEROS_CHANNEL`, `SERVEROS_RELEASE_PUBKEY`). A binary built without a
public key cannot install updates, which is the safe failure.

## More to read

- [Reference](docs/reference.md): the crates, the gateway, integrations, updates, test fixtures and the wire protocol
- [Deploys](docs/deploys.md) and [running apps](docs/running-apps.md)
- [Scaling](docs/scaling.md)
- [Project networks](docs/project-networks.md)
- [Moving machines](docs/moving-machines.md)

## Contributing

<a href="https://serveros.com/contributors"><img alt="Ten small pixel robots" src=".github/assets/robots.svg" width="100%"></a>

Bug reports, fixes and ideas are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first: the daemon runs as root, so changes to what it's allowed to do get an
issue and a maintainer's agreement before any code. Security problems go to
[security@serveros.com](mailto:security@serveros.com), never a public issue.

## Licence

[GNU Affero General Public License v3.0](LICENSE). Copyright © 2026 ServerOS
Cloud Ltd. You can run it, read it, change it and share it. If you run a
changed version for other people over a network, you have to offer them the
source of your changes under the AGPL too.

Releases published before the switch to the AGPL were under the Business
Source License 1.1; they're available under the AGPL-3.0 as well.

The ServerOS name and logo aren't covered by the licence; see the
[trademark policy](.github/TRADEMARKS.md).

Companies making more than $500,000 a year that build ServerOS into their
product, resell it or put their own brand on it: please read
[Commercial use](LICENSING.md#commercial-use). Smaller companies can get a
commercial licence free through our
[startup programme](LICENSING.md#startup-programme). For anything else, email
[dylan@serveros.com](mailto:dylan@serveros.com).
