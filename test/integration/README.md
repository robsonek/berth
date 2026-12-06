# Integration smoke test (release gate)

`provision_test.go` runs berth's full provisioning pipeline against a **real**
Debian 13 (Trixie) host and asserts the end state. It is the v1 release gate.

The test is guarded by the `integration` build tag, so the normal
`go test ./...` never builds or runs it. It is also opt-in at runtime: it
`t.Skip`s unless `BERTH_TEST_SERVER` points at a server config.

## What it asserts

After running the pipeline with `--skip-ssl` (TLS needs real DNS and is
exercised separately), the test connects to the target and checks:

- `systemctl is-active` reports `active` for `nginx`, `php<version>-fpm`,
  `mariadb`, and `valkey-server` (the last only when `valkey: true`).
- `nginx -t` exits `0` (valid generated config).
- `mariadb --protocol=socket -e 'SELECT 1'` exits `0` (socket-auth DB reachable).
- `GET http://<host>/` returns a response. A `502 Bad Gateway` is acceptable:
  nginx and PHP-FPM are up but no application is deployed yet.

### Alias groups

For every site with `aliases`, the test stages the site's tenant-unique PHP
probe and requests it under each alias name, through the host address with
that name as `Host` (and as SNI over TLS). The exact marker must come back,
which proves the site's FPM pool answered. It proves the name reaches the
site's own server blocks only over HTTPS (the certificate must be valid for
that name) or with `nginx.reject_unknown_hosts` on. Over plain HTTP without
the catch-all, nginx answers an unknown name with the first vhost it loaded,
so a name missing from the site's blocks still gets the marker when that
vhost is the site's own.

Each group is probed on the scheme its own certificate state serves: HTTPS
once the group's certificate exists on the host, otherwise HTTP (the group's
HTTP-only server block). Over HTTPS the certificate must be valid for that
name and name exactly the group's names, nothing more and nothing less, and
the key exchange must be the hybrid post-quantum group over TLS 1.3, as for
the site's own domain. Trust follows the group's effective mode,
not the site's: a self-signed group skips CA verification, and a Let's
Encrypt group is verified on an unflagged `BERTH_TEST_SKIP_SSL=false` run.

A group without a certificate is logged, not failed, in two cases: a run
that skipped TLS, and a Let's Encrypt group with a name the `tls` step's DNS
check refuses (the step skips such a group with a warning): a name that does
not resolve to the host, or one that also resolves to an address of the
host's IPv4 or IPv6 family that is not the host's. After
a TLS run, any other group without a certificate fails the test.

The `berth status` check covers the groups too. Each site must list exactly
its groups, with their names in config order and their certificate mode.
After a TLS run, each group's certificate must be present, except in the two
cases above.

### Unknown hosts (`nginx.reject_unknown_hosts`)

With `nginx.reject_unknown_hosts: true`, the test checks the catch-all
default server through the host address:

- On :80, a request with `Host: unknown.invalid`, and an HTTP/1.0 request
  with no `Host` header, must have the connection closed without any
  response (`return 444`).
- On :443, a TLS handshake with SNI `unknown.invalid`, and one with no SNI,
  must be refused with a TLS alert before the server presents any
  certificate (`ssl_reject_handshake`). A closed port, no answer, a close
  without an alert, or a non-TLS answer does not count as a refusal.

The catch-all refuses the bare-address probes (`GET http://<host>/` and its
HTTPS twin) by design. They are skipped unless `host` itself is a site domain
or an alias name.

The test has no QUIC client, so check the QUIC listener by hand, with a curl
built with HTTP/3:

```bash
curl -v --http3-only -k --resolve unknown.invalid:443:203.0.113.10 https://unknown.invalid/
```

The request must fail, and the `-v` output must show no certificate for any
configured name.

## You need a systemd host, not plain Docker

The pipeline drives `systemctl`, `ufw`, and `sshd`. A stock Docker container has
no init system, so use one of the following.

### Option A — LXD / Incus container (fast, local)

LXD/Incus system containers run real systemd.

```bash
# Incus (or substitute `lxc` for LXD):
incus launch images:debian/13 berth-smoke
incus exec berth-smoke -- bash -c '
  apt-get update &&
  apt-get install -y openssh-server sudo ufw &&
  systemctl enable --now ssh'

# Get the container IP and allow root login with your key for bootstrap:
incus exec berth-smoke -- mkdir -p /root/.ssh
incus file push ~/.ssh/id_ed25519.pub berth-smoke/root/.ssh/authorized_keys
IP=$(incus list berth-smoke -f csv -c4 | cut -d' ' -f1)
echo "container IP: $IP"
```

Containers need `security.nesting`/privileges for `ufw` to manage nftables; if
`ufw` cannot load rules, launch with:

```bash
incus launch images:debian/13 berth-smoke -c security.privileged=true
```

### Option B — Ephemeral Debian 13 VPS (closest to production)

Provision a fresh Debian 13 droplet/instance at any cloud provider with SSH key
auth for `root`, then destroy it after the run. This is the most faithful target
(real kernel, real `ufw`, real `sshd`) and is recommended for release sign-off.

## Server config

Create a throwaway `servers/smoke.yml` pointing at the host (see the project's
`init` output for the schema). Minimal example:

```yaml
id: smoke-test-0001    # required — stable machine identity (secret-cache key)
host: 10.0.0.42        # container IP or VPS address
ssh:
  user: root           # bootstrap user; berth creates the `berth` account
  port: 22
  key: ~/.ssh/id_ed25519
php:
  version: "8.4"
  source: auto
database:
  engine: mariadb
valkey: true
queue: true
scheduler: true
sites:
  - domain: smoke.example.test
    deploy_path: /var/www/smoke
    database: {name: app, user: app}
    repository: https://github.com/example/app.git
    ssl: false
```

The test connects non-interactively, so the host key must already be trusted:
either pin it via `ssh.fingerprint` in the config, or add it to your
`~/.ssh/known_hosts` first (`ssh-keyscan -H <host> >> ~/.ssh/known_hosts`).

## Running

```bash
# BERTH_TEST_SERVER must be an ABSOLUTE path: `go test` runs each test with
# the package directory as its working directory, so a repo-relative path
# would resolve under test/integration/ and the test fails to load the config.
BERTH_TEST_SERVER="$PWD/servers/smoke.yml" go test -tags integration -v ./test/integration/...
```

Optional knobs: `BERTH_TEST_SKIP_SSL=false` exercises TLS end-to-end (needs
real public DNS pointing at the host), and `BERTH_TEST_SSL_STAGING=true` —
effective only together with `BERTH_TEST_SKIP_SSL=false`, since Let's
Encrypt issuance is otherwise skipped — issues from the staging CA (use it
for repeated runs; the production CA rate-limits to 5 certificates per
domain set per 168 h). The
suite skips CA verification on staging-flagged runs: a staging certificate
is untrusted by design, and such a run may equally have preserved an
earlier production certificate (berth never replaces a valid one), which
the suite deliberately does not try to tell apart. Full CA verification
happens only on an unflagged `BERTH_TEST_SKIP_SSL=false` run.

Without `BERTH_TEST_SKIP_SSL`, TLS runs whenever the config has a
self-signed certificate, for a site or for an alias group. On a TLS run,
every Let's Encrypt name (site domain or alias name) must resolve to the
host. A name that does not gets no certificate, the `tls` step stays
unconverged, and the second-run idempotency check fails. For a group whose
DNS is not ready, use `ssl_mode: selfsigned`.

Tear the host down afterwards (`incus delete -f berth-smoke`, or destroy the
VPS). Re-running against the same host is safe: every step is idempotent.

One asymmetry to know about: berth never reverts a vhost from HTTPS to
HTTP, so a re-run with `BERTH_TEST_SKIP_SSL=true` against a host that
already has certificates from an earlier TLS run keeps serving HTTPS. The
suite handles this by deciding per site from the actual on-host cert state
(such sites are probed over HTTPS with CA verification skipped) — the skip
flag only prevents NEW issuance, it does not downgrade existing sites.
