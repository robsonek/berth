# Changelog

Notable changes to berth. Older releases are documented on the
[GitHub Releases](https://github.com/robsonek/berth/releases) page.

## [1.3.0] — 2026-12-06

A config that sets `sites[].aliases` or `nginx.reject_unknown_hosts` should
raise its `requires_berth` to `v1.3.0`, so an older berth names the version it
needs instead of rejecting the key. A config that sets neither renders the same
files as before.

### Added

- **One site, several domains (`sites[].aliases`).** A site can now answer on
  more names than its `domain`, listed in groups: every name reaches the same
  deploy path, OS user, PHP-FPM pool and database, and the application tells
  them apart by the `Host` header. Each group gets its own nginx server blocks,
  ACME webroot and certificate — Let's Encrypt or self-signed (`ssl_mode` per
  group, the site's by default) — never shared with the site's domain or
  another group, so one group's DNS lapse or failed renewal leaves the others
  alone. The group's first name is its identity (lineage, webroot and
  self-signed directory are named after it): changing the later names
  re-issues the certificate with exactly the new list, reordering issues a new
  one, and removing a group sweeps its blocks, lineage, webroot and
  self-signed directory. A Let's Encrypt lineage already named like a group's
  first name that berth did not issue is never re-issued; the group fails
  with an error instead. A Let's Encrypt group that needs a certificate while
  one of its names does not resolve to the host — or also resolves to an
  address of the host's IPv4 or IPv6 family that is not the host's, such as a
  stray AAAA record — is skipped with a warning, even when an older
  certificate exists; when a reorder or a dropped first name re-keyed the
  group, its old certificate is kept until the new one is issued. Alias names
  are lowercase hostnames of at most 46 characters (longer names overflow
  nginx's default `server_names_hash_bucket_size`), at most 100 per group, a
  Let's Encrypt group's names have at least two labels, and every hostname
  appears once in the config. A config with alias groups or
  `nginx.reject_unknown_hosts` holds every site `domain` to the same 46
  characters: a second server on a port makes nginx hash all server names.
  `berth status` reports each group's certificate (an `aliases` list per site
  in `--json`, a line per group in the drill-down, counted in the CERTS
  column). A group can run self-signed until
  its DNS moves to the host, then switch to Let's Encrypt — the README's "One
  site, several domains" walks through the cutover.
- **`nginx.reject_unknown_hosts` refuses names no site serves.** With it on,
  berth writes a catch-all default server
  (`/etc/nginx/conf.d/berth-default-server.conf`): a request for an unknown
  name or the bare IP address gets its connection closed on port 80
  (`return 444`) and its TLS handshake refused on port 443 before any
  certificate is presented (`ssl_reject_handshake`), QUIC included with an
  HTTP/3 site. An HTTP/1.1 request without a `Host` header gets nginx's bare
  400, which names no nginx version (`server_tokens off`), and the catch-all
  carries the site vhosts' TLS protocol, cipher and session settings, since
  as the default server they govern the handshake on its ports. Without the
  knob nginx answers such requests with the first site it loaded and shows
  that site's certificate. With the knob on, the application's `/up` health
  route, too, answers only through a configured name. Default off; turning it
  off again removes the file berth wrote.

### Changed

- **One failing certificate no longer stops the others.** The `tls` step now
  works through every site and alias group even after one fails, then reports
  every failure together. Sweeping removed certificates still waits for a run
  without failures. With alias groups in the config, the renewal hook and
  certbot's timer are converged even in a run with failures, so a group that
  keeps failing cannot keep the other certificates from being reloaded after
  their renewal; without alias groups they wait for a run without failures,
  as before. A single site without aliases fails exactly as it did, with the
  same message.

### Fixed

- **The orphan sweep keeps a renewal config whose certificate paths name
  another lineage.** `certbot delete` follows the paths a renewal config
  names, so deleting a hand-copied config could have deleted the other
  lineage's certificate with it. A config is now swept only while its
  archive and certificate paths are its own lineage's; any other is left
  alone, like every lineage berth did not issue.

## [1.2.5] — 2026-12-06

### Security

- **nginx must load OpenSSL 3.5 or newer, which keeps TLS key exchange
  post-quantum.** berth's HTTPS vhosts set no `ssl_ecdh_curve`, so nginx uses
  OpenSSL's default TLS 1.3 groups — and from OpenSSL 3.5 that list leads with
  the hybrid post-quantum `X25519MLKEM768`, which protects a session that
  negotiates it against later decryption of recorded traffic by a quantum
  computer. The `nginx` step now checks the OpenSSL the installed nginx loads
  (`nginx -V`): an older one is reported as drift (`status --drift` names
  it), and after installing nginx the step stops before it writes, validates,
  starts or reloads anything when the binary still falls short (`--force`
  does not bypass it). Debian 13 ships
  OpenSSL 3.5 and both nginx sources berth installs link it, so a supported
  host sees no change. The README's security section now describes the
  post-quantum posture of berth's SSH and TLS channels.

### Changed

- **Dependencies refreshed to their newest minor and patch releases.**
  `golang.org/x/crypto` 0.60.0 (berth's SSH client), `pkg/sftp` 1.13.13,
  Bubble Tea 2.2.0, and the indirect `x/ansi` 0.12.0, `ultraviolet` and
  `afero` 1.16.1. The SSH client still negotiates the hybrid post-quantum
  `mlkem768x25519-sha256` first. No behaviour change is intended.

## [1.2.4] — 2026-11-22

### Added

- **`berth status --drift` shows step warnings.** A step can be converged and
  still have something to report — a pending reboot, or services that still
  run a replaced library and that berth does not restart. Those warnings were
  visible only in `provision` and `--dry-run`; the fleet view now lists each
  as a `! <step>: …` line under the host, the drill-down shows them, and
  `--json` carries them as a `warnings` list on the step. They are not drift
  and do not change the exit code.

### Fixed

- **A Composer berth did not install is no longer reported as kept current.**
  When the `composer` on the host's `PATH` is not `/usr/local/bin/composer`
  (the Debian package, say), berth leaves it alone and its self-update cron
  does nothing for it — yet the step reported "daily self-update cron in
  place" and nothing else. Each run now warns, naming both paths. It is a
  warning, not drift.

## [1.2.3] — 2026-11-22

### Changed

- **Dependencies refreshed to their newest minor and patch releases.**
  Bubble Tea 2.1.2, Lip Gloss 2.1.1, `golang.org/x/crypto` 0.59.0,
  `golang.org/x/term` 0.48.0 and the indirect modules they pull in
  (`x/sys`, `x/text`, `x/sync`, `pflag` 1.1.0, …). No behaviour change is
  intended.

### Fixed

- **The "left for a reboot" warning no longer points at a command that is not
  there.** When dbus (or a network manager) was the only service still on a
  replaced library, the warning said it was "not in the command above"
  although no command had been printed. That part now appears only next to
  the restart command.

## [1.2.2] — 2026-11-22

### Changed

- **The `restarts` warning says how to restart, and what not to.** The
  warning naming the services berth does not restart now ends with the
  `sudo systemctl restart …` command for them, ready to paste. dbus and the
  network managers are no longer in that list: restarting them on a live host
  can break systemd's own services or cut the operator's connection, so they
  get a warning of their own and are left for a reboot.

## [1.2.1] — 2026-11-22

### Fixed

- **`restarts` no longer restarts the database or Valkey under running
  workers.** The step restarted Supervisor last, so queue workers were still
  running while their database and Valkey went away and their jobs failed
  mid-flight (`RedisException: No such file or directory` for the seconds of
  the restart). The step now stops the running Supervisor programs first,
  restarts the dependencies, waits until the database accepts connections
  and the Valkey sockets exist, and only then starts the same programs again.
  Workers get five minutes to finish their current job; a program still busy
  after that is named in a warning and the restarts go ahead. The programs
  come back before the restarts they do not depend on, so a later failure
  cannot leave them stopped, and one program that is still stopping never
  keeps the others down. The scheduler cron and HTTP requests are not held
  back.

### Changed

- **README: changing `php.version` starts with maintenance mode.** Installing
  the new version's CLI package switches the system `php` immediately, so the
  recipe now begins by putting the applications into maintenance mode and
  stopping the Supervisor programs, and ends by bringing them back.

## [1.2.0] — 2026-11-22

### Added

- **A provision restarts services that still run a replaced library.** A
  package upgrade restarts the service whose own package changed; everything
  that only uses an upgraded library (OpenSSL, libc, …) kept running the old
  copy until someone restarted it, with nothing to say so. The new last step,
  `restarts`, finds the running services that still execute a library or
  binary which was replaced on disk and restarts the ones berth manages — the
  database server, the per-site Valkey instances, PHP-FPM, nginx, Supervisor,
  cron and fail2ban, in that order. nginx and PHP-FPM are restarted only after
  their config checks pass, and Supervisor programs that were running come
  back. Services berth does not manage (sshd, system services, a Supervisor
  or Valkey the config does not make berth run) and a pending reboot are
  reported as warnings on every run, also when nothing is restarted; berth
  never reboots the host.
  `provision --dry-run` and `status --drift` show the pending restarts, so
  the rule is: after packages were upgraded, run `berth provision` (README,
  "After a package upgrade"). **A provision of a host with pending restarts
  now restarts those services, the database included.**

### Fixed

- **A package upgrade no longer reads as a pending reload.** When
  unattended-upgrades (or an operator) upgrades nginx or PHP-FPM, the package
  bumps the modification time of a config directory berth watches and
  restarts the service. berth compared that directory only against its own
  reload stamp, so `provision --dry-run` and `status --drift` reported the
  `site` step (or `nginx`, `php`, `hardening`) as changed on a healthy host
  until the next provision. The check now also accepts a service that is
  running and was started after the newest watched file: a start loads the
  whole configuration on disk. A plain reload berth did not make, a stopped
  service, and an interrupted provision still read as pending.

- **Repository signing keys are refreshed before they expire.** berth fetched
  each upstream key once and afterwards only compared its fingerprint, so a
  host kept that first copy forever. Upstreams extend a key's validity under
  the same fingerprint; the copy of the Surý key that hosts hold today expires
  on 2028-02-04, and from that day apt would have rejected the repository on
  every host provisioned before the extension. A provision now fetches the
  key again (still verified against the pinned fingerprint) once the copy on
  the host is within 180 days of its expiry, at most once every 7 days. The
  refresh replaces the keyring only and never unregisters the repository: if
  the upstream cannot be reached, or has not published an extended key yet,
  the run continues and warns with the expiry date. This covers berth's own repositories and the ones declared
  under `apt.repos`. Keys without an expiry date are left alone.

### Changed

- **`provision --dry-run -v` says why a step is planned.** A planned step's
  change list is often everything the step can do (`site` lists its whole
  repertoire), which hides what actually differs. With `-v` the plan line is
  now followed by `      why: <reason>` when the step gives one. Output
  without `-v` is unchanged.

## [1.1.0] — 2026-11-22

A config that sets `composer.auto_update` or `php.version: "8.6"` should raise
its `requires_berth` to `v1.1.0`, so an older berth names the version it needs
instead of rejecting the key or the value.

### Added

- **Composer keeps itself up to date.** The `composer` step now manages
  `/etc/cron.d/berth-composer-update`, which runs
  `composer self-update --stable` every day at 04:17 as root against
  `/usr/local/bin/composer` and logs to the journal
  (`journalctl -t berth-composer`). Until now Composer stayed at whatever
  version was current on the day of the first provision. **Existing hosts
  receive the cron on their next provision** and from then on follow
  Composer's stable channel, a future major release included; the installed
  binary itself is not touched by the provision. Opt out with the new
  `composer.auto_update: false`, which removes berth's cron (a file berth did
  not write at that path is left alone) and leaves updating to you.
  `berth init` asks for it. A provision still never updates Composer itself,
  so a new Composer release is never reported as drift.
- **PHP 8.6** is an accepted `php.version` (`"8.6"`), installed from the Surý
  repository like every version other than Debian's stock 8.4, and offered by
  `berth init`. The wizard default stays 8.5. `php.version` is still immutable
  on a provisioned host: moving an existing host to 8.6 follows the manual
  migration recipe in the README.

## [1.0.2] — 2026-11-16

### Security

- **Go 1.27.3 → 1.27.4, clearing one standard-library advisory.**
  GO-2026-6859 (`net/http`: an HTTP/1 server crash through a
  `MaxBytesReader` header race) is fixed in 1.27.4. berth is an HTTP client
  only, so the server-side fault was not reachable in practice; the scheduled
  govulncheck run flagged it because `net/http` is linked in. A toolchain
  change only, with no code change.

## [1.0.1] — 2026-11-02

### Changed

- `berth init` now writes the config with `go.yaml.in/yaml/v3`, the
  maintained successor of the archived `gopkg.in/yaml.v3` (the library viper
  already used to read configs). The written file is byte-identical: every
  example, test and local config tried serialises the same with both
  libraries. The binary now carries a single YAML library.

## [1.0.0] — 2026-11-02

The first stable release. From 1.0.0 berth follows Semantic Versioning for the
surfaces listed in the README's
[Versioning](https://github.com/robsonek/berth/blob/v1.0.0/README.md#versioning)
section. Upgrading from 0.36.0 takes one config change: the **BREAKING**
`requires_berth` entry below.

### Changed

- **BREAKING: every config must declare `requires_berth:`**, the oldest berth
  release the config works with (e.g. `requires_berth: v1.0.0`; raise it when
  the config starts relying on something a newer release introduced). A
  config without it no longer loads, and the error names the line to add,
  with this binary's version. The key is checked right after the file is
  read, before the rest is parsed, so a config written for a newer berth
  fails with `requires berth >= vX.Y.Z, this binary is …` instead of listing
  keys this binary does not know. Both spellings are accepted, `v1.0.0` and
  `1.0.0`, and nothing else (no partial version, no pre-release or
  `git describe` suffix). `berth init` writes the version it is itself (a
  `make build` binary a few commits past a tag writes that tag). A
  development build (`go build`, version `dev`) still requires the key but
  skips the comparison; its `berth init` writes none and says so. berth
  v0.36.0 and older do not know the key and reject it as unknown, so going
  back to such a binary deliberately means removing the line from the
  config. **To upgrade:** before the first v1.0.0 run, add
  `requires_berth: v1.0.0` directly under the `id:` line of every config.

### Added

- **Host version floor.** `/var/lib/berth/version-floor` (root-owned, the
  managed marker plus a `VERSION=` line such as `VERSION=v1.0.0`) records
  the newest berth version — release or source build — that has changed the
  host, so an older binary cannot quietly undo what a newer one set up. The
  `preflight` step raises it to the running binary's version on every real
  run, before any other change on the host — under `--only` and `--skip-ssl`
  too, and even when the run later fails. A run by the same version leaves
  the file alone; upgrading to a newer release is never blocked. A binary
  built from source past a tag (`make build`, version `v1.0.0-3-gabc1234`)
  records that full version and counts as newer than the `v1.0.0` release:
  moving such a host to the release binary is a rollback and needs
  `--allow-downgrade` (a source build stamped with
  `make build VERSION=v1.0.0` records `v1.0.0` instead). Existing hosts
  have no floor yet, and their first v1.0.0 run records it. A binary older
  than the floor stops in `preflight` before it touches the host (`host was
  last changed by berth vX.Y.Z, this binary is … — use vX.Y.Z or newer`),
  and so does an unreadable or malformed floor file; `--dry-run` and
  `berth status --drift` report the same stop and never write the floor.
  The new `provision --allow-downgrade` is the deliberate rollback: the run
  goes ahead and lowers the floor to the running version (or rewrites an
  unreadable file). It is run-global, so it reaches `preflight` under
  `--only` as well. **`--force` never bypasses the stop** — it authorizes
  overwriting files berth does not manage, never running an older berth
  over a newer one. A development build neither reads nor writes the floor
  (a real run warns that it was skipped). The file's path and its
  `VERSION=` line are frozen by a contract test: every future berth reads
  them.
- **Host session lock: one berth session per host.** `berth provision` (with
  any flags, `--dry-run` included) and `berth status --drift` take an
  exclusive lock on the host right after connecting and hold it until they
  finish, so two workstations or terminals never interleave on one server —
  and two berth versions started side by side can no longer leave the version
  floor below the newer one. A second session stops at once, before its first
  step and before any change: `host is busy: another berth session holds
  /var/lib/berth/session.lock — berth v1.0.0 provision by ops@ws (pid 4711)
  since 2026-11-02T09:32:00Z; wait for it to finish`. In `status --drift` a
  busy host is reported as a drift scan that did not run (its other probes
  still report, and the exit code says it could not be fully probed); several
  configs of one `host` and `ssh.port` are scanned one after another. Plain
  `berth status` and `berth site key` take no lock. The lock frees itself
  when the session ends, when berth crashes or its connection is closed, and
  after 90 seconds without berth's heartbeat (sent every 20 seconds; this
  also covers a connection that died silently); there is no flag to break
  it, and `--force` never bypasses it. A run that loses the lock midway
  stops with `lost the host session lock …` and sends no further command to
  the host; stopping berth yourself (ctrl+c, SIGTERM, a `status` timeout) is
  never reported as a lost lock. The lock is `flock(2)` on
  `/var/lib/berth/session.lock` (`root:root 0600`, so a site user cannot hold
  it), created by the first real `provision`; `--dry-run` and
  `status --drift` never create it and run unlocked on a host without it, but
  where it exists they write their own holder line into it. The path and the
  `flock(2)` mechanism are frozen by a contract test: every future berth
  takes exactly this lock. berth v0.36.0 and older do not know it.

### Fixed

- In the plain `berth status` table (`--no-tty`, or any output that is not a
  terminal) and in the table view of the interactive status screen, the rows
  printed under a host — probe errors, the drift abort reason, the offsite
  answer — no longer widen the HOST column or carry trailing spaces. A long
  drift abort reason used to push BERTH and every later column far to the
  right.

## [0.36.0] — 2026-10-29

### Added

- **`firewall:` block** — declarative inbound rules and an off switch for the
  host firewall, both handled by the `hardening` step. `firewall.allow` lists
  rules berth owns: each entry (`name`, `port`, optional `proto` tcp|udp and
  `from` address or CIDR) becomes one ufw rule carrying the comment
  `berth:<name>`, spelled exactly as `ufw show added` prints it
  (`ufw allow 10050/tcp comment 'berth:zabbix'`, or the
  `allow from <from> to any port <port> proto <proto>` form with a source),
  added after the built-in SSH/80,443[/443 udp] rules and before
  `ufw --force enable`. An entry removed from the config is deleted from the
  host on the next run (by the exact printed line) and a changed entry is
  deleted and re-added; rules without a `berth:` comment — hand-added ones and
  berth's built-ins — are never selected for deletion, and a `berth:` comment on a rule
  shape berth never writes (application profile, `route`, interface rule)
  stops the step for manual clean-up instead of a guess. A rule already
  present for the same port/protocol/source is replaced by berth's (ufw keeps
  one rule per tuple) and owned from then on; a leftover berth rule that
  coincides with a built-in is taken over by the built-in `ufw allow`, which
  the plan reports instead of a delete. Validation requires a canonical `from`
  spelling (the one ufw prints: bare host, lowercase compressed IPv6, network
  address, no `/0`, no IPv4-compatible or -mapped IPv6), refuses an entry equal
  to a built-in rule and two entries for one tuple. `firewall.enabled: false`
  keeps ufw disabled (`ufw --force disable` when it is active; the package is
  installed only when the firewall is on and never removed) while fail2ban and
  the sshd hardening stay — a deliberate downgrade for hosts behind a
  provider firewall. With the firewall on and ufw installed, every run lists
  the added ufw rules (`ufw show added`, read-only, in the C locale) so a
  rule dropped from the config is swept even when the list is now empty;
  `berth status --drift` reports missing,
  extra or changed berth rules and an active ufw under `enabled: false`;
  `--dry-run` prints the literal ufw commands. A rule half-written by ufw (its
  IPv6 write failed while ufw still reported success) or half-removed by hand
  (`ufw delete <n>` of one address family) is not detected — a documented
  boundary; delete the remaining family and provision again. A config
  without the block issues the same mutations as before on a host without
  `berth:` rules; a leftover `berth:` rule is swept — or taken over by the
  built-in rule it coincides with — even after the whole block is removed.

### Changed

- The `hardening` step now fails closed on `ufw status`: exit 127 reads as
  "ufw not installed", on a zero exit the first line must be exactly
  `Status: active` or `Status: inactive`, and anything else (an iptables or
  configuration failure, an unrecognized output) stops the step with the
  error instead of being read as "inactive" — previously a failing
  `ufw status` counted as "not active" and sent the run into an Apply that
  would fail on its first `ufw allow`. Both ufw probes (`ufw status`,
  `ufw show added`) run under `LC_ALL=C LANGUAGE=C` — ufw translates them
  through Python's gettext, which reads `LANGUAGE` before `LC_ALL` — so the
  status text and listing header are compared in English on every host.
- The HTTP/3 firewall check now requires the exact built-in `ufw allow 443/udp`
  line in `ufw show added` instead of matching `443/udp` anywhere in the
  `ufw status` table; a source-limited or commented `443/udp` rule no longer
  satisfies it.

## [0.35.0] — 2026-10-29

### Added

- **`valkey_queue`** (default off, requires `valkey: true`) gives every site a
  second, dedicated Valkey instance for the application's job queue, kept
  apart from the cache/session instance so memory pressure on the cache can
  never evict jobs. It is the same unit template with different values:
  `berth-valkey-<pool>-queue.service` running as the site user, socket
  `/run/berth-valkey/<pool>/queue.sock` in the same owner-only runtime
  directory as the cache socket, data under
  `/var/lib/berth-valkey/<pool>-queue/`, `maxmemory` from the new
  `tuning.valkey_queue_maxmemory` (default `256mb`), a fixed
  `maxmemory-policy noeviction` and fixed `appendonly yes` /
  `appendfsync everysec` persistence. The `valkey` step manages it exactly
  like the cache instance (drift, liveness, binary freshness, PONG as the
  site user, heal-restart, orphan sweep), `berth status` lists the queue
  units after the cache ones, `status --drift` pings each queue socket,
  the supervisor ordering drop-in waits for the queue instances too, and
  the first seed of a site's `shared/.env` adds `REDIS_QUEUE_HOST` /
  `REDIS_QUEUE_PORT=0` (seed-time only, never checked later). The per-site
  backup takes a point-in-time RDB snapshot of the queue instance
  (`<pool>-queue-<ts>.rdb`, `valkey-cli --rdb` over the socket, bounded to
  5 minutes so a wedged instance fails the run instead of holding the
  backup locks) before the
  sidecar, records `VALKEY_QUEUE_DATA` in the manifests and prunes the
  snapshots with the other artifacts — the snapshot is diagnostic only,
  berth never restores a queue from it. `berth init` asks for the knob
  (only when Valkey is on) and for the queue limit. Because both instances
  share one runtime directory, both units carry
  `RuntimeDirectoryPreserve=yes` while the knob is on, so switching it on
  or off re-renders the cache unit once and restarts that instance; a
  config that never sets the knob renders byte-identical units. With the
  knob on, a site whose pool name ends in `-queue` is refused (it would
  share the queue instance's unit and data-directory names).

### Changed

- **The `valkey` step refuses a foreign-owned instance data directory.**
  A removed site keeps its data under `/var/lib/berth-valkey/` on purpose,
  and systemd's `StateDirectory=` re-owns an existing directory's contents
  to the unit's user on the next start — so a later site whose derived
  directory name coincided (a re-added domain under a different
  `sites[].user`) silently inherited a previous tenant's dataset. The step
  now checks, before anything is installed, swept or written, that an
  existing `/var/lib/berth-valkey/<pool>` (and `<pool>-queue`) is a
  directory owned by the site's user, and stops the run otherwise with the
  way out (move or remove the directory, or pin `sites[].user` to its
  owner); `--force` does not override it. A healthy host, where the
  directories are absent or already the site user's, sees no change.
- The per-site backup script's retention prune now also matches
  `<pool>-queue-*.rdb`, berth's own queue-snapshot name, whether or not
  `valkey_queue` is on (the script is re-rendered on every berth upgrade
  anyway, with no reload attached).
- The `backups` step now lists `valkey` among its prerequisites, so
  `--only backups` refuses to run while the Valkey fleet is unconverged
  (with `valkey_queue` the script snapshots the queue instance through its
  socket); on a host without Valkey the prerequisite is satisfied as before.

## [0.34.0] — 2026-10-27

### Added

- **`nginx.gzip`** (default on) compresses text responses — HTML, JSON, CSS,
  JS, SVG, XML, plain text — dynamic PHP output included. Until now only the
  static `/build/assets/` location was compressed; with `nginx.source: nginx`
  every PHP response left the host uncompressed (nginx.org's stock
  `nginx.conf` keeps `gzip` commented out), and with `nginx.source: debian`
  only `text/html` was, by the stock `nginx.conf`. The `nginx` step now
  writes a managed `/etc/nginx/conf.d/berth-gzip.conf` (`gzip_vary on`,
  level 5, 256-byte minimum, a text-type list) whose shape follows
  `nginx.conf`: berth reads the directives set directly in its `http` block
  and leaves out every gzip directive already there (`gzip`, `gzip_vary`,
  `gzip_proxied`, `gzip_comp_level`, `gzip_min_length` — nginx rejects a
  second one in the same context as a duplicate; `gzip_types` is additive
  and always written), so Debian's stock `gzip on;` and any tuning an
  operator uncommented stay theirs, while nested `server`/`location` blocks
  do not count. The file is classified
  first in the step's Check (a foreign file at its path refuses unless
  `--force`, on a fresh host too) and sits under nginx's reload stamp.
  `gzip: false` removes a berth-managed drop-in (a foreign file is left
  alone) and leaves gzip to the stock `nginx.conf`. `berth init` asks for
  it; the default answer writes no `gzip:` line. A config that never sets
  the knob gets the file on its next provision — the first run after
  upgrading reports `nginx` unsatisfied once and reloads it. A `gzip off;`
  in `nginx.conf`'s `http` block is refused outright (Check and Apply) with
  the two ways out, since the drop-in could only duplicate it.

## [0.33.2] — 2026-10-25

### Fixed

- **A provider's cloud-init no longer makes `system.hostname` drift after
  every reboot.** cloud-init's `manage_etc_hosts` rewrites `/etc/hosts` on
  each boot with its own unmarked `127.0.1.1 <fqdn> <short>` line, which the
  `system` step reported as drift and replaced. A single `127.0.1.1` line
  that names the configured hostname (FQDN first, then the short name) now
  counts as converged with or without the berth marker and is left as it
  is. A line naming anything else, or a second `127.0.1.1` line, is still
  replaced without `--force`, as before. cloud-init's own settings are not
  touched.

## [0.33.1] — 2026-10-25

### Fixed

- **A lost local secret cache no longer costs the offsite restic password.**
  When `~/.berth/<id>.secrets.json` lacks the repository password but the
  host's `/etc/berth/offsite.env` holds one, the `offsite` step adopts it
  into the cache (with a warning) instead of generating a new one. Before,
  the generated password was written over the host's copy before the
  repository probe reported "wrong password", destroying the last copy of
  the key to every offsite snapshot unless the operator kept a third one.
  The password is adopted whatever repository the file names (the warning
  names it when it differs from the config) and with or without the berth
  marker (overwriting an unmarked file still needs `--force`). berth now
  generates a password only when that file does not exist; an existing file
  that cannot be read, or holds no readable, contract-valid password, stops
  the run with the `berth secret set` recipe and the value is never printed. The S3 key pair
  is still not adopted: the run asks for it first, as before.

## [0.33.0] — 2026-10-25

### Added

- **`apt.upstream_updates: manual`** keeps berth's upstream repositories
  (Surý, nginx.org, MariaDB, PGDG) out of unattended-upgrades. Since 0.32.0
  the APT periodic run updates their packages and restarts the services they
  ship; with `manual` the operator picks the moment instead. `base` then
  removes its `/etc/apt/apt.conf.d/52berth-unattended-upgrades` drop-in (a
  file there that berth did not write is left alone, even with `--force`).
  The repositories stay configured, and updates from Debian's own
  repositories are still applied automatically. Provisioning still installs
  missing upstream packages but never upgrades installed ones: the php,
  nginx and database steps install them with `apt-get install --no-upgrade`,
  as berth already installs the PostgreSQL server package. A missing package
  can still pull in newer dependencies: Surý's `php<ver>-*` packages require
  the exact version of `php<ver>-common`, so installing a missing one (a new
  PHP extension, say) can upgrade `php<ver>-common` and with it every
  installed `php<ver>-*` package. The README gains a
  "Controlled upstream update" procedure for the maintenance window. The
  default (`auto`, or no key) keeps today's behaviour, so no host drifts.
- **`workers: running`** has berth start each site's Supervisor programs (the
  queue worker and every daemon) and keeps them up across reboots. It is set
  server-wide or per site (`sites[].workers` wins). The default, `dormant`
  (or no key), keeps today's behaviour byte for byte: `autostart=false`, and
  berth starts nothing, so no host drifts. With `running` the `site` step
  renders `autostart=true`, so Supervisor starts the programs by itself after
  a reboot. After `supervisorctl update` it starts every program that is not
  RUNNING, and fails when one does not reach RUNNING. The error quotes
  supervisorctl's status lines with their reason (such as `Exited too
  quickly` or `can't find command`) and names both
  `/var/log/supervisor/<program>.log` and `/var/log/supervisor/supervisord.log`,
  where spawn errors land; for a program supervisord never loaded it points
  at `supervisord.log` and the conf instead. The `site` step's Check reports
  a stopped program as drift, so the next run starts it again.
  Until `<deploy_path>/current` exists the programs stay dormant and the run
  warns; provision again after the first deploy. So that the programs do not
  race their backends at boot, the `supervisor` step writes the systemd
  drop-in `/etc/systemd/system/supervisor.service.d/berth-after.conf` while
  any site runs `running`: it orders `supervisor.service` `After=` the
  database unit and every site's `berth-valkey-<pool>.service` (ordering
  only, no `Wants=`/`Requires=`), followed by `systemctl daemon-reload`. Once
  no site runs `running` the step removes its drop-in again and leaves a file
  it did not write alone. Its Check reads that one path on dormant hosts
  too; they get no file and no daemon-reload. In dormant mode, a run that
  is about to rewrite the conf of a running program warns that `supervisorctl
  update` leaves it STOPPED. The README documents the cutover: flip
  `scheduler` and `workers` together and run one provisioning.
- **The `database` step refuses a `shared/.env` that disagrees with the keys
  berth provisions.** berth seeds `shared/.env` once and never rewrites it,
  so a file written for another config kept the app on a database, role or
  cache berth never set up while every run reported green. On every run, in
  Check and before Apply changes anything on the host, an existing `.env`
  must now carry `DB_DATABASE` and `DB_USERNAME` matching the site's
  `database` block and an absent or empty `DB_URL` and, with `valkey: true`,
  `REDIS_HOST` set to the site's own socket
  (`/run/berth-valkey/<pool>/valkey.sock`), `REDIS_PORT=0`, an absent or
  empty `REDIS_PASSWORD` and `REDIS_URL` (`KEY=`, `""`, `''`, `null` or
  `(null)`), and an absent or `phpredis` `REDIS_CLIENT`. A set `DB_URL` or
  `REDIS_URL` would override the other keys in Laravel, and only phpredis
  reads the socket host with port `0` the way berth seeds it. Values may be
  unquoted, double-quoted or single-quoted, and trailing whitespace is
  ignored. Each of these keys must appear on at most
  one line: a duplicated key is refused whatever the values
  (`<KEY> appears <N> times in <path>; keep exactly one line`), since a
  correct line must not vouch for a duplicate the app may read instead. A
  key assigned in another form phpdotenv reads (`export KEY=…`, leading
  whitespace or spaces around `=`) is refused as well, with the canonical
  line to write instead. The error lists every duplicated or disagreeing key
  at once, with the expected line for each mismatch, and never prints the
  current value. Like the
  existing `DB_CONNECTION` check, `--force` does not override it.
  **Behaviour change:** a host whose `.env` disagrees (for example
  `REDIS_HOST=127.0.0.1` under `valkey: true`, left over from a seed without
  Valkey) now stops provisioning at the `database` step instead of running
  on with an app that talks to the wrong backend. Fix the listed lines in the
  `.env` and run again. A host without a `shared/.env` is unaffected.
- **`sites[].repository_key`** installs a deploy key you already have instead
  of generating one, so a key the git host trusts no longer has to be copied
  to the server by hand. It is the path of a local private key (`~` allowed)
  and requires `repository`. berth reads and parses it on the workstation
  before it probes the host: a missing file, a file that is not a private
  key, or a passphrase-protected key stops the run. The `accounts` step
  writes the key to `/home/<user>/.ssh/id_ed25519` (0600) and its `.pub`
  (0644, comment `<user>@<git-host>`) as the site user, with the key on
  stdin, never on a command line or in a log. Every carriage return is
  removed (CRLF line endings become LF) and a missing final newline is
  added, since OpenSSH refuses to load a key file in either form. When the
  host already holds that key the step is satisfied (a missing `.pub`, or
  one that carries another key, is rewritten). When it holds a different
  key, berth refuses and names both SHA256 fingerprints;
  `--only accounts --force` replaces it (and, like any
  `--force` of that step, also lets it overwrite an `authorized_keys` berth
  did not write). The Check compares keys with a read-only
  `ssh-keygen -y -f <key>`. Without `repository_key` nothing changes: berth
  generates a key when there is none and never replaces one.
- **`berth init` sets the new knobs:** `apt.upstream_updates` and `workers`
  in the advanced server options, a site's `workers` override in its advanced
  options, and `repository_key` in a separate form after the core site form,
  asked only when the site has a `repository`.

### Changed

- **The MariaDB client is called as `mariadb` and `mariadb-dump`.** MariaDB
  12.3 marks the `mysql*` program names as deprecated and prints a warning
  naming the replacement. Debian 13's MariaDB 11.8 and mariadb.org's 12.3
  both ship the new names, so berth now uses them everywhere: the `database`
  step's SQL and its read-only `information_schema` probes, the dump in the
  per-site backup script, and the `backups` step's prerequisite check
  (`command -v mariadb-dump`). The backup script
  (`/usr/local/sbin/berth-backup-<pool>`) changes bytes, so the first run
  after upgrading re-applies it once. The README's restore command now pipes
  into `mariadb`. PostgreSQL (`psql`, `pg_dump`) is unchanged.

### Fixed

- **A daemon `command` that starts with a relative path is refused at
  load.** supervisord looks up a command's first word from its own working
  directory (`/` under systemd) before it changes into `directory=`, so
  `command: scripts/run.sh` was never found: the program went FATAL without
  starting and its log stayed empty. A first word that contains `/` must now
  be absolute (`sites[i].daemons[j].command: "<path>" is a relative path; …`);
  run a relative script through an interpreter instead, for example
  `bash scripts/run.sh`. A bare name looked up in `PATH` (`php`, `bash`) is
  still accepted. The first word is read the way supervisord splits the
  line, quotes removed, so a quoted absolute path such as
  `"/usr/bin/php" artisan reverb:start` is accepted. Such a config never
  worked, so no working host changes.

## [0.32.1] — 2026-10-24

### Changed

- **GitHub release notes now come from this file.** The release body used to
  be GoReleaser's list of commit titles, so a release's behaviour changes
  (e.g. 0.32.0's nightly upstream upgrades) were visible on GitHub only as a
  PR title. `release.yml` now publishes the tag's `CHANGELOG.md` section plus
  a compare link to the previous tag (`.github/scripts/release-notes.sh`), and
  fails before building or publishing anything when that section is missing
  or empty. CI runs the script on the newest section on every PR. The 0.31.0
  and 0.32.0 release pages were updated by hand to the same form.
- **`github/codeql-action` v4.38.2 → v4.39.1**, which supersedes dependabot's
  #94 (proposing v4.38.3, already two releases stale). Dependabot could not
  refresh #94 itself: its three PR slots (`open-pull-requests-limit: 3`) were
  held by PRs kept red by the advisories below. The changes affect CI only:
  CodeQL bundles 2.27.2 and 2.27.3, a raised minimum bundle (2.20.7; berth
  uses the default bundle), and a new `checkout_path` check in `analyze`,
  which does not apply because berth checks out at the workspace root and
  does not set the input.
- **dependabot's `open-pull-requests-limit` 3 → 10**, enough for every pinned
  action at once, so a batch of red PRs can no longer fill every slot and
  leave a stale one unrefreshed, as happened to #94. Its other two PRs from
  that batch landed as proposed: `actions/upload-artifact` v7.0.2 (#95,
  retries on HTTP 429) and `goreleaser/goreleaser-action` v7.3.0 (#96,
  dependency updates, and it reuses a goreleaser binary already in the
  runner's tool cache).
- **`golang.org/x/crypto` v0.58.0, `golang.org/x/term` v0.47.0,
  `github.com/pkg/sftp` v1.13.12, `charm.land/bubbletea/v2` v2.1.0**, which
  also move `x/sync`, `x/sys`, `x/text`, `ultraviolet`, `x/ansi`,
  `go-runewidth` and `xo/terminfo` forward as their requirements. These are
  maintenance releases, not security fixes; govulncheck was already clean on
  the previous set.
  - x/crypto adds the ML-DSA (post-quantum) host-key and public-key
    algorithms. They are appended after the existing defaults, so the order
    of preference against today's hosts is unchanged. It also fixes the CBC
    ciphers in encrypt-then-MAC mode, and `knownhosts` now accepts CRLF line
    endings.
  - The sftp client returns an error on a malformed server reply instead of
    panicking, which hardens the transfer under `WriteFile`.
  - bubbletea fixes a deadlock in its signal goroutine at shutdown and falls
    back to default dimensions on a 0x0 terminal.
  - x/term only moves x/sys.

  Nothing berth writes to a host changes.
- **govulncheck v1.8.0 → v1.9.0** in the CI gate and the weekly scan; the new
  release only updates its dependencies.
- **golangci-lint v2.14.0 → v2.15.0** (all four pins, in both passes in
  `ci.yml` and both in `release.yml`). Its errcheck 1.30 now reports dropped
  values from channels of type `error`. The two such receives in
  `internal/ssh` (the exec teardown wait and a keepalive test) now bind the
  value to a name, because the bare `_ = <-ch` form trips staticcheck S1005.
  revive's `enable-default-rules` was re-probed on v2.15.0 and is still
  required.
- **CI now runs `goreleaser check`**, using the same unpinned `~> v2` range as
  `release.yml`. A new GoReleaser release that rejects `.goreleaser.yaml`, or
  deprecates a property it uses, now shows up on an ordinary PR instead of at
  tag time. The check fails on deprecations too, even though a release would
  only warn. Releases stay on the newest v2 on purpose: the range never
  crosses into v3, and dependabot does not bump this input, so a pin would go
  stale.

### Fixed

- **Go 1.27.1 → 1.27.3, clearing eight standard-library advisories.** Since
  2026-10-12 govulncheck (the `vuln` CI job and the weekly scan) has failed
  on GO-2026-6603, -6605, -6608, -6610, -6611, -6613 and -6617 (`net/http`
  HTTP/1 and HTTP/2, `net/textproto`/`mime/multipart`) and GO-2026-6607
  (`crypto/tls` ECH), all fixed in 1.27.2; 1.27.3 is the current patch
  release. Exposure was low: most of them need an HTTP or TLS server, which
  berth does not run, and berth's own code uses `net/http` only for the
  composer installer-signature fetch. Still, every release binary up to and
  including 0.32.0 was built with the affected toolchain, so this is a
  toolchain change only, with no code change. Under 1.27.3 govulncheck v1.8.0
  reports no reachable vulnerability. The one module-level advisory it still
  lists (GO-2026-5932, the unmaintained `x/crypto/openpgp`) has no fix, and
  berth does not import that package. Because this is a patch bump inside the
  1.27 minor, golangci-lint stays at v2.14.0, which lints both passes at zero
  issues. The unit suite passes with `-race -shuffle=on`, all five release
  targets cross-build, and `go mod tidy` (GoReleaser's before-hook) leaves
  `go.mod` untouched.

## [0.32.0] — 2026-10-01

### Fixed

- **Automatic security updates now cover berth's upstream repositories.**
  berth enabled `unattended-upgrades` but never extended its allowed
  origins, so packages from Surý, nginx.org, MariaDB and PGDG were never
  updated automatically — a host on PHP 8.5 would have missed the 11-CVE
  8.5.11 release indefinitely. `base` now writes the managed
  `/etc/apt/apt.conf.d/52berth-unattended-upgrades` with one
  `origin,codename,site` pattern per upstream repository the config uses
  (and removes berth's file when none is), validating the bytes with
  `apt-config` before they are published. **Behaviour change:** all updates
  from those repositories — including new nginx mainline releases — now
  install, and their services restart, in the host's APT periodic runs, as
  Debian packages already did. On a long-lived host the first APT periodic
  run after upgrading berth applies the whole accumulated backlog at once
  (possibly several nginx mainline releases plus database and PHP-FPM
  restarts); consider a supervised `sudo unattended-upgrade -d` right after
  the first provision. Surý and PGDG default-major metapackages are
  blacklisted so they cannot pull a second PHP branch or PostgreSQL major;
  the README describes the exact rules, the precise scope of that guarantee
  and the few non-metapackages that consequently stay manual.
- **A provision run no longer bumps the PostgreSQL metapackage.** The
  database step installed `postgresql` with a plain `apt-get install -y`, so
  once PGDG repointed it at the next major any run in which the database
  step applied (e.g. adding a site) installed that major and a second
  cluster beside the running one. It now installs with `--no-upgrade`.
  Consequently, switching `database.source` from `debian` to `pgdg` on an
  existing Debian PostgreSQL host no longer upgrades the metapackage in that
  run; the versioned server package follows through unattended upgrades (or
  `apt-get upgrade`). A manual `apt upgrade`/`apt full-upgrade` is not
  constrained by the blacklist and would install PGDG's default major beside
  the running cluster — use `apt-get upgrade` or `apt-mark hold postgresql`.
- **Note for `--only` users:** the first run after upgrading, on a host that
  uses an upstream repository, must be a full provision or `--only base`;
  until then `--only` of any step that requires `base` refuses with `base`
  among the unmet prerequisites.

## [0.31.0] — 2026-09-30

### Changed

- **Go 1.26.8 → 1.27.1.** Nothing in the 1.27 release notes reaches what
  berth does: it sets no GODEBUG (so the settings 1.27 removes —
  `asynctimerchan`, `tlsrsakex`, `tls3des` and friends — cannot bite), its
  only local HTTP client is the composer installer-signature fetch, which the
  `net/http` changes leave alone, and the `net.UnixConn` EOF change sits below
  `x/crypto/ssh/agent`, which berth only dials. The one user-visible effect is
  a platform floor: **Go 1.27 requires macOS 13 Ventura or later, so the
  darwin release binaries no longer start on macOS 12.** Linux and Windows
  targets are unchanged. The unit suite passes under 1.27.1 with `-race
  -shuffle=on`, all five release targets cross-build, and `go mod tidy`
  (GoReleaser's before-hook) leaves `go.mod` untouched, so the pre-listed
  Charm v2 modules stay put.
- **golangci-lint v2.13.2 → v2.14.0** (all four pins — both passes in
  `ci.yml` and both in `release.yml`). A Go minor bump needs a linter built
  with that minor; the official v2.14.0 binaries are built with go1.27.0 and
  lint the tree at zero issues in both passes. revive's `enable-default-rules`
  was re-probed on v2.14.0 and is still load-bearing (a misnamed probe `var`
  is caught with the flag and missed without it).
- **`github/codeql-action` v4.37.9 → v4.38.2**, which supersedes dependabot's
  #89 (proposing v4.38.0, already two releases stale). Contents are CI-only:
  CodeQL bundles 2.27.0 and 2.27.1, native linux-arm64 bundles, toolcache
  cleanup and experimental per-language bundles.
- **govulncheck v1.6.0 → v1.8.0** in both the CI gate and the weekly scan.
  Still zero vulnerabilities affecting berth code; the lone module-level
  finding (GO-2026-5932, the unmaintained `x/crypto/openpgp` package) has no
  fixed version and is not imported by berth.
- **`golang.org/x/crypto` v0.57.0, `golang.org/x/term` v0.46.0,
  `charm.land/bubbletea/v2` v2.0.10**, pulling `x/sync`, `x/sys` and `x/text`
  forward as their requirements. Maintenance releases, not security fixes:
  x/crypto only moves its own x/ dependencies, x/term now processes bytes
  returned together with a read error, and bubbletea stops sending terminal
  capability queries when input is disabled (they could leak raw escape
  sequences). Nothing berth writes to a host changes.

## [0.30.2] — 2026-09-08

### Changed

- **`golang.org/x/crypto` bumped to v0.56.0**, which fixes the two
  `x/crypto/ssh` denial-of-service vulnerabilities the weekly scan flagged as
  reachable from berth code (GO-2026-6354, a deadlocked undecided channel, and
  GO-2026-6355, a deadlocked established channel — both reached through
  `ssh.Dial` in `internal/ssh`). Each is an exposure to a malicious peer on the
  other end of the connection, so the practical risk to a client dialling its
  own fingerprint-pinned host was low, but `govulncheck` is a binary gate and
  failed on every weekly run. `golang.org/x/text` moves to v0.41.0 as
  x/crypto's own requirement; no other module changes, and berth's behaviour on
  a host is untouched. `govulncheck` reports zero vulnerabilities affecting
  berth code again — the single remaining module-level finding (GO-2026-5932,
  the unmaintained `x/crypto/openpgp` package) has no fixed version, is not
  imported by berth, and does not fail the scan.
- **CI pins and the Go patch release moved forward: `github/codeql-action`
  v4.37.6 → v4.37.9, golangci-lint v2.12.2 → v2.13.2 (all four pins — both
  passes in `ci.yml` and both in `release.yml`), Go 1.26.6 → 1.26.8.** None of
  this is a security bump: 1.26.7 fixed `net/http` and 1.26.8 cgo, the
  compiler, the runtime and `debug/elf`/`os`, all plain fix rounds rather than
  the security release 1.26.6 itself was, and `govulncheck` is clean on both.
  The codeql-action bump only carries CodeQL bundle 2.26.3 and 2.26.4 (4.37.8
  had no user-facing changes); it supersedes a dependabot PR that had been
  open since 18 August proposing the now two-releases-stale v4.37.7. The
  linter bump was verified to leave the tree at zero issues in both passes,
  and revive's `enable-default-rules` was re-probed on v2.13.2 — a bare
  `rules` list still replaces the default rule set, so that flag stays
  load-bearing and its annotation now records both verifications.
- **`charm.land/bubbletea/v2` bumped to v2.0.9 and `charm.land/lipgloss/v2` to
  v2.0.6**, pulling `charmbracelet/ultraviolet`, `x/ansi` and `go-colorful`
  forward as their own requirements. TUI-only: nothing berth writes to a host
  changes. The `internal/ui` tests pass, but they assert that rendered output
  *contains* the expected cells rather than matching it byte for byte, so a
  purely cosmetic spacing or ANSI change from lipgloss would not be caught
  there.

## [0.30.1] — 2026-08-17

### Changed

- **Go toolchain bumped to 1.26.6**, which fixes the four standard-library
  vulnerabilities the weekly scan flagged as reachable from berth code
  (GO-2026-6218 `net/url`, GO-2026-6090 `crypto/tls`, GO-2026-5972
  `encoding/asn1`, GO-2026-5026 `net/http`/idna). All workflows now resolve
  the Go version from `go.mod` (`go-version-file`) instead of a floating
  `"1.26"` spec, so a stale patch release cached on the runner can no longer
  be silently used — after a bump, CI either downloads the declared version
  or fails loudly. `govulncheck` reports zero vulnerabilities affecting
  berth code again.
- **`github/codeql-action` pinned to v4.37.4, and dependabot now groups that
  action so its two halves always move in one PR.** `codeql-action/init` and
  `codeql-action/analyze` are separate dependencies to dependabot but a single
  unit to CodeQL, which aborts the scan when the pair straddles two releases
  (`Loaded a configuration file for version X, but running version Y`).
  Ungrouped, one upstream release therefore arrived as two pin bumps that were
  each red on their own and could only go green once both had landed — with
  `main` red in between. CI-only; no change to what berth does on a host.

## [0.30.0] — 2026-07-31

### Added

- **Every pipeline `Check` is now enforced by contract test to issue only
  read-only commands**, across a matrix of server configurations × five
  modelled host states — the configurations reach the branches one config
  cannot (every opt-in system knob, a deploy repository, the PostgreSQL
  engine) — with named, evidence-backed exceptions for the probes whose only
  host-side effect is a line in a service log or the journal. Any command
  containing a shell metacharacter must match an audited registry of the
  exact scripts berth generates, byte for byte, so editing a probe helper
  forces a fresh audit of what it sends to the host. Closes the last
  deferred item of the `berth status` work.

### Fixed

- **`preflight` no longer sources `/etc/os-release`.** Its Check ran
  `. /etc/os-release && …`, so a tampered or corrupted file executed arbitrary
  commands as root from inside a read-only check — including under
  `berth status --drift`. The codename is now read as data. Same class as the
  offsite env sourcing hardened in 0.29.0.
- **The PostgreSQL engine's `psql` calls no longer read `~postgres/.psqlrc`.**
  Both invocations ran without `-X`, and a psql startup file can carry `\!`
  shell escapes — so a tampered or corrupted `.psqlrc` executed arbitrary
  commands as the `postgres` user from inside a read-only check, including on
  every `berth status --drift` sweep against a PostgreSQL host. Both now pass
  `-X` (the probe from its Check, the SQL batch from Apply alike). Same class
  as the `preflight` fix above.
- **The documented effect of `berth status --drift` was incomplete.** The help
  text and README admitted a single log-file side effect, but the sweep runs
  every validator provisioning runs, and more of its probes than the docs
  named leave a log-side trace on every invocation — a validator's notice in
  its own service's log and, until the entry below removed it, a PAM session
  pair in the journal from the valkey liveness probe's `runuser` wrapper.
  Both now make the accurate, general promise — a few probes leave a line in
  a service log or the journal; no configuration, data, packages, services
  or certificates change — and the contract test above is what keeps it
  honest. No behaviour changed; the claim was imprecise, not the code.
- **The valkey liveness probe no longer writes to the journal.** It ran
  `valkey-cli` through `runuser`, which opens a PAM session, and pam_unix
  logs a session open/close pair per invocation — so a read-only check wrote
  two journal lines per site on every run, including every
  `berth status --drift` sweep (the probe the entry above names). It now runs
  through `setpriv`, which changes the credentials without PAM and writes
  nothing. Cross-tenant isolation is unchanged, verified on a live
  provisioned Debian 13 host: the probe still answers PONG on the tenant's
  own socket and Permission denied on a sibling's.

## [0.29.0] — 2026-07-30

### Added

- `berth status`: read-only fleet view — drift, TLS expiry, backup freshness,
  service health and disk across every server config, as an interactive TUI
  with `--json` and plain-table output. It never changes a server's
  configuration, data, packages, services or certificates; `--drift` runs the
  same validators provisioning runs (`nginx -t` can create a missing log file).
  Trust-on-first-use is disabled for the sweep. `--offsite` additionally queries
  the offsite restic repository, sourcing its credentials from the host's own
  `/etc/berth/offsite.env` so no secret enters the status process. The exit code
  reflects whether **probing** succeeded — an unreachable host, a partial probe
  failure or an aborted drift scan — and deliberately NOT whether anything needs
  attention: an expiring certificate or a stale backup is an answer, so filter
  with `--json` (whose shape is a golden-tested contract). Known limitation: for
  PostgreSQL the service column reflects Debian's umbrella `postgresql.service`,
  which stays active while a cluster is down — real cluster liveness is deferred
  along with per-site database health.

### Changed

- **`/etc/berth/offsite.env` is now parsed, never evaluated as shell**
  (hardening from an external adversarial review): the nightly offsite backup
  script, the provisioning repository probe/init and the `berth status`
  offsite query all load the file through one strict allowlist parser instead
  of `set -a; . file`, so a drifted or hand-edited copy can no longer execute
  commands as root — it fails loudly instead (the status probe reports it as a
  malformed-file discrepancy). Comment and blank lines are inert and simply
  skipped — the managed marker itself is one, and an operator's hand-added
  annotation does not break the nightly backup. For every file berth itself
  writes the loaded environment is identical to what sourcing produced.
  Expect a **one-time rewrite of the managed `/usr/local/sbin/berth-offsite`
  script** on each offsite-enabled host's next provision run (ordinary
  managed-file drift).
- **Seven more name derivations are now frozen by contract test.** The per-site
  valkey unit, the two certificate bases and `CertDir`, the three offsite paths
  and the PHP-FPM service name moved into `internal/config` (the steps delegate,
  byte-identically) and joined `TestDerivationsAreFrozen` with literal
  expectations. They name artefacts that already exist on provisioned hosts —
  systemd unit filenames, certificate directories, managed key and env paths —
  and were previously pinned only *transitively*, because every test expectation
  was computed with the same function it was meant to pin. Renaming any of them
  now requires a conscious BREAKING entry here, which is the point.

### Fixed

- **Host-derived text is sanitised before it reaches the terminal**
  (hardening from an external adversarial review): the fleet table/detail
  views and the provisioning renderers (TUI and plain) now visibly escape
  control characters in every string that originates on a host — manifest
  version, probe and drift errors, step reasons, changes, warnings and error
  text — so a compromised or drifted host can no longer clear the screen,
  spoof rows or drive OSC clipboard writes through berth's output. Escapes
  are shown (`\x1b`, `\r`, …), never silently dropped.
- `apt`: the keyring fingerprint probe no longer initialises root's GnuPG home
  (`pubring.kbx`/`trustdb.gpg` were created on every run by a read-only check).

## [0.28.0] — 2026-07-30

### Added

- **`apt:` config block** — declare extra third-party apt repositories
  (https-only, 40-hex fingerprint pinned, written to the `berth-*` namespace
  and swept when undeclared) and extra packages (install-only). New
  always-registered `apt` step; `berth init` collects both.

### Changed

- **berth's own upstream source lists (sury/nginx.org/MariaDB/PGDG) are now
  managed files**: they carry the managed marker (existing marker-less lists
  are adopted automatically — no `--force` needed; expect a one-time rewrite
  per host), content drift re-applies them (a future URI/suite change in a
  berth release now propagates to provisioned hosts), and switching a source
  back to `debian` removes the upstream repo — installed packages keep their
  upstream versions until manually downgraded (see README). A foreign
  (non-berth, non-legacy) file at one of these source-list paths now aborts
  the run unless `--force` when that source is selected — previously the
  existence-only probe silently accepted it.

## [0.27.1] — 2026-07-29

### Changed

- **Offsite S3 default prefix is now `<id>`** (was `berth/<id>`). When
  `backups.offsite.prefix` is unset, the repository lands at
  `s3://<bucket>/<id>` instead of `s3://<bucket>/berth/<id>` — the leading
  `berth/` was redundant when the operator already dedicates a bucket (a
  common `bucket: berth` produced a doubled `berth/berth/<id>`). Behavioral
  change only for configs relying on the default prefix: the composed
  repository string moves, so the next run initializes a fresh repo at the
  new path and leaves earlier snapshots at the old path untouched — pin
  `prefix: berth/<id>` to keep the previous location. Configs with an
  explicit `prefix` are unaffected.

## [0.27.0] — 2026-07-29

### Added

- **Offsite backups (restic)** — `backups.offsite` ships the nightly local
  backup artifacts to an encrypted restic repository (any S3-compatible
  endpoint, or SFTP with a dedicated pinned key): one box-level snapshot
  per night plus `forget --prune` with a configurable keep policy
  (7d/4w/6m default). The YAML stays secret-free — S3 credentials enter
  the local secret cache via the new `berth secret set` command, and the
  repository password is auto-generated into the same cache (keep a copy
  outside both machines: it IS the backup). The step is always registered:
  removing `backups.offsite` sweeps the host artifacts it left behind and
  never touches the remote repository. On already-provisioned hosts the
  next run re-renders every local backup script once (they now take a
  shared artifacts lock, so an offsite snapshot never catches a
  half-written archive) — a one-time, reload-free re-apply.
- **Sub-daily offsite retention** — `backups.offsite.keep` gains `last` and
  `hourly` (restic `--keep-last` / `--keep-hourly`), so running offsite more
  than once a day can retain several copies per day instead of collapsing to
  one. Opt-in (default off) and additive to the existing daily/weekly/monthly
  policy.

## [0.26.0] — 2026-07-29

### Added

- **CI hardening pack** — tests now run on ubuntu, macOS and Windows with
  `-race -shuffle=on`; an ubuntu `checks` job cross-builds all five release
  targets and lints the workflows themselves (actionlint); a separate
  `vuln` job, gated on the core gates, runs `govulncheck` on every PR;
  weekly scheduled `Vulnerability scan` and `CodeQL` workflows watch
  `main` between releases. Tools run via `go run <module>@<pinned-version>`
  — no new third-party actions.
- **TLS orphan sweep** — removing a site from the config now also removes
  its TLS leftovers on the next run: the Let's Encrypt lineage (via
  `certbot delete`; ownership is decided by parsing the renewal config's
  webroot parameters — a foreign lineage, even one whose hooks mention
  berth's paths, is invisible to the sweep), the ACME webroot, and any
  self-signed material under `/etc/ssl/berth/`. Previously the abandoned
  lineage kept failing its renewals until a manual `certbot delete`. A
  site merely switched to `ssl: false` but still present in the config is
  deliberately left alone.
- **Seven more bug-finder linters** — gosec, errorlint, bodyclose, nilerr,
  copyloopvar, intrange and unparam join the hard lint gate; 44 reported
  findings cleaned across the two lint passes (36 on the default tree, 8
  more on the `-tags integration` leg, one G204 reported by both), still
  zero `//nolint` directives and no linter dropped. gosec runs with
  G301/G302/G304/G306 globally excluded (file modes and operator-supplied
  paths are this tool's domain) plus exactly three path+text-scoped
  exclusion rules, all justified in `.golangci.yml`: two deliberate
  local-`/bin/sh` test fixtures (G204) and the integration harness's
  explicit-trust HTTPS probes against the operator's own test box
  (G402/G704). The three G106 findings were fixed outright by pinning the
  SSH test harness's real host key, and both nilerr sites were
  restructured behavior-identically — neither needed an exclusion.
  Cleanup byproducts: `slices.Equal` replaces a hand-rolled comparison,
  the ssh-agent dial gained a bounded timeout, and a dead test-only
  production method was deleted.
- **Fuzzing** — native Go fuzz targets for the untrusted-input parsers
  (config YAML loading, fingerprint validation, `.env` rendering, secret
  envelope decoding); seed corpora run as regular tests in every CI run,
  and a weekly `Fuzz` workflow gives each target five minutes on `main`.

### Changed

- **BREAKING (behavioral): `--skip-ssl` runs no longer write the host
  manifest.** The `tls` step is now always registered except under
  `--skip-ssl` — it owns the new orphan sweep and the deploy-hook
  drift-removal even when no SSL site remains (previously a config that
  dropped its last SSL site stranded both forever). Consequently every
  `--skip-ssl` run omits an always-run step and therefore withholds the
  "fully provisioned" attestation (previously a no-SSL config attested
  even under `--skip-ssl`). On a host with no TLS traces the always-on
  step costs three discovery probes plus one hook probe per run.

### Fixed

- Secret-cache writes on Windows failed deterministically on the directory
  fsync ("Access is denied": a directory handle opened for reading cannot
  be flushed there). The directory-durability fsync is now Unix-only. File
  contents are still fsynced on every platform; the replacing rename is
  atomic on Unix, while on Windows directory-entry durability is
  best-effort via NTFS metadata journaling.

## [0.25.0] — 2026-07-28

### Added

- Dependabot now watches the SHA-pinned GitHub Actions, so the workflow pins
  no longer fossilize (Go modules stay hand-managed on purpose).
- **Lint gate** — golangci-lint v2 (pinned v2.12.2) now runs as a hard gate
  in CI and before every release: the default bug-finder set plus revive,
  misspell and gocritic, with the gofmt formatter enforced (previously
  `gofmt -l` was a by-convention gate CI never checked). Two conscious
  config exceptions are commented in `.golangci.yml` (revive
  exported/package-comments, staticcheck QF1001); the gate runs as two
  passes — the default tree plus `-tags integration` for
  `test/integration/` — mirroring the repo's two `go vet` invocations;
  the whole tree was brought to zero findings with no `//nolint`
  directives, and `make lint` runs the same check locally.

### Changed

- Go toolchain bumped to 1.26.5 (`go.mod` directive and both CI workflows)
  and all direct dependencies updated to their latest patch releases:
  bubbletea 2.0.8, lipgloss 2.0.5, pkg/sftp 1.13.11, x/crypto 0.54.0,
  x/term 0.45.0 (plus transitive bumps, including x/text 0.40.0 which
  closes the informational GO-2026-5970 advisory). `govulncheck` reports
  zero vulnerabilities affecting berth code.
- First fruits of the dependabot watch: `actions/checkout` bumped to v7.0.1
  and `actions/setup-go` to v7.0.0 (ESM/dependency migrations upstream; no
  behavior change for this repo's workflows).

### Fixed

- The integration suite no longer fails a healthy host when
  `BERTH_TEST_SKIP_SSL=false` is combined with `BERTH_TEST_SSL_STAGING=true`:
  every HTTPS probe now shares one trust decision, and a staging-flagged run
  never performs CA verification (a staging certificate is untrusted by
  design, and such a run may equally have preserved an earlier production
  certificate). The suite README documents the SSL knobs, the required
  absolute `BERTH_TEST_SERVER` path, and the certed-box re-run asymmetry.

## [0.24.0] — 2026-07-28

### Added

- **Host provisioning manifest** — a new terminal `manifest` step records
  `/var/lib/berth/manifest` (`VERSION`, plus `PROVISIONED_AT` = when that
  version first fully provisioned the host), so future upgrades can branch
  on "last fully provisioned by" instead of probing the filesystem. The
  manifest attests that the full pipeline completed AND converged on that
  version: a run that knowingly left work undone (e.g. Let's Encrypt
  issuance skipped because DNS does not point at the host yet) withholds
  the write with a warning, leaving any attestation from a prior converged
  run intact. Partial (`--only`) runs neither read nor write it, and a
  pipeline truncated by `--skip-ssl` does not attest at all.
- **Per-site backup manifest** — `/var/backups/berth/<pool>/manifest` records
  the berth version, engine, database/user names, site user and deploy path
  of the site's current configuration; the offsite copy of a backup directory
  is now self-describing. Each backup run additionally writes a per-pair
  `<pool>-meta-<timestamp>.manifest` sidecar recording the same facts as of
  that very run — for archives predating a config change, trust the pair's
  own sidecar over the directory manifest. The recorded version makes the
  backups step re-apply once after every berth upgrade (byte-identical
  rewrites of its other files, no reload).
- **`queue: none`** — a per-site opt-out from the server-wide `queue: true`
  worker (symmetric with the `queue: horizon` shorthand).
- Contract tests freezing the managed-marker text, the on-host default
  values, and the name-derivation functions; changing any of them now
  requires a conscious BREAKING changelog entry.

### Changed

- **BREAKING: the legacy top-level `database.name` / `database.user` spelling
  is gone.** Every site now carries its own `database: {name, user}` block
  (the wizard has always written it this way). A config still using the
  top-level spelling fails to load naming the unknown key — move the two
  values into the site's block.
- **BREAKING: pre-v0.22 (pre-envelope) local secret caches are no longer
  read.** The identity step no longer upgrades legacy flat caches; a flat
  file under `~/.berth/` is rejected with advice. No released berth wrote
  that format for a host that still exists. The legacy-format test writer
  (`secret.SaveCache`) is gone with it. A console password set by a
  pre-envelope berth loses its ownership marker with the discarded cache, so
  `break_glass: false` will leave it untouched — lock it manually with
  `passwd -l berth` or copy the `console:berth` entry into the new cache
  first.
- **BREAKING: `id` is now required in every config.** It is the stable key
  of the local secret cache; a host rename must never silently re-key it.
  `berth init` has always generated one — add `id: <name>` to hand-written
  configs. A tombstone pointing at a DIFFERENT id than the config declares
  is now a hard error (a renamed `id` used to silently orphan the cache,
  including the break-glass console-password ownership marker).
- **BREAKING: hosts provisioned by earlier releases must be re-provisioned
  fresh.** The managed fail2ban jail moved to
  `/etc/fail2ban/jail.d/99-berth.conf` — berth no longer claims the
  operator's `jail.local`, and a leftover berth-written `jail.local` loads
  AFTER `jail.d/` and silently overrides the new drop-in. The per-site
  sudoers moved to `/etc/sudoers.d/berth-<user>` — a leftover
  `/etc/sudoers.d/<user>` from an earlier release stays an ACTIVE duplicate
  grant beside it (sudo reads both files). The deploy sudoers grant itself
  changed as well. There are deliberately no migration shims before the
  first real deployment.
- **The deployer's FPM reload is now version-stable**: the per-site sudoers
  grants `/bin/sh /usr/local/sbin/berth-reload-fpm` (a berth-managed
  wrapper) instead of `systemctl reload php<ver>-fpm`, so a future PHP
  version migration never breaks deploy pipelines. Update your deploy.php
  accordingly (README shows the new line).
- Removed the three on-host migration shims for artifacts renamed during
  pre-release development: the scheduler cron (`berth-<pool>` →
  `berth-site-<pool>`), the sshd drop-in (`berth.conf` → `00-berth.conf`)
  and the pre-per-site valkey tuning drop-in. The removed-site cron sweep
  now matches `berth-site-*` exactly. Every box berth has ever provisioned
  is disposable and is reset before the first real deployment; no surviving
  host carries any of these paths.
- Dropped two dead config decode hooks (`time.Duration`, comma-`[]string`) so
  no future field silently gains an alias spelling.
- The endpoint re-bind advice now prescribes the narrow
  `--only identity --force` form (a bare `--force` would also authorize
  unmanaged-file overwrites in every other step of that run) — and the
  engine now enforces that scoping: under `--only`, `--force` reaches the
  target step alone, while the always-run steps executing ahead of it run
  unforced. Previously `--only site --force` also handed `--force` to the
  identity step, which reads it as re-bind authorization — an unrelated
  forced run could silently re-bind the secret cache's endpoint.
- The backup retention prune now matches only berth's own artifact names —
  an operator-parked `.gz` in the backup directory is no longer deleted.

### Fixed

- **A lost id-keyed secret cache no longer reads as fresh state.** A host
  tombstone pointing at the config's OWN id while
  `~/.berth/<id>.secrets.json` is missing (deleted, incomplete restore) used
  to bind a fresh EMPTY envelope, silently disowning every secret the lost
  cache held — including the console-password ownership marker, without
  which `break_glass: false` leaves a still-usable berth-set password
  behind forever. All three reconciliation sites (identity check, identity
  apply, the cache migration itself) now refuse with advice: restore the
  file from backup, or settle the console password manually
  (`passwd -l berth`) and remove the tombstone to rebuild.
- The apt lock-timeout drop-in
  (`/etc/apt/apt.conf.d/99-berth-lock-timeout`) now obeys the managed-file
  drift policy it carries the marker for: a foreign file at that path
  aborts the run unless `--force`, instead of being clobbered by the
  always-run preflight on every run (even under `--only`).
- The accounts step now probes every sudoers drop-in's owner and mode
  (root:root 0440), not just its content. sudo refuses a drop-in that is
  not root-owned 0440 wide, so a correct-content grant broken by metadata
  drift stayed both broken and permanently green; it now heals on the next
  run.
- **Restores are order-insensitive.** The `database` step now detects when
  the live `shared/.env` and the local secret cache hold DIFFERENT values for
  the DB password or `APP_KEY` (e.g. an older `.env` restored over a freshly
  provisioned host) and reconciles toward `.env`: the role's password is
  reset and the cache re-synced. Previously that state stayed green forever —
  the app locked out of its database and the cache permanently poisoned with
  a wrong `APP_KEY`. The README's Full-restore order now documents the
  reconciling second run. Reconciliation also refreshes a `~/.my.cnf` /
  `~/.pgpass` that provably held berth's previous credential (an
  operator-customized file is left alone).
- An operator-managed `APP_KEY` whose shape berth does not recognize no
  longer hard-errors the `database` step's apply — it is treated as "not
  berth's to back up" (previously any apply on such a host failed).
- A cached DB password or `APP_KEY` whose shape is corrupt (a hand-edited or
  tampered `~/.berth/` cache) now fails the `database` step loudly and
  unconditionally: every per-site cached secret is shape-validated up front
  in both check and apply, before any value comparison or remote mutation.
  Previously the validation was inline and path-dependent — a corrupt cached
  `APP_KEY` behind an operator-shaped live key stayed green forever, and a
  corrupt value handed to apply surfaced only after packages and SQL had
  already run.
- Negative `tuning.php_max_execution_time` / `tuning.php_max_input_vars`
  are rejected at validation instead of silently mapping to the defaults.
- The `database` step's three whitespace-sensitive `.env` probe scripts now
  pin `LC_ALL=C`. Under `LANG=C.UTF-8` (the target hosts' default),
  `[[:space:]]` in grep/sed also matches Unicode whitespace that the Go side
  does not trim, which could produce a false-green password agreement or
  endless `APP_KEY` drift. (The client-auth containment probe stays unpinned
  on purpose: fixed-string grep has no locale-sensitive operation.)

## [0.23.0] — 2026-07-27

### Fixed

- **Secret redaction is now real, not implied.** Steps have always registered
  generated credentials with a redactor, but nothing ever applied it to
  output — the masking a reader would assume from `redactor.Add(pw)` did not
  exist. The engine now masks every event field (reasons, change lists,
  warnings, errors — with `errors.Is`/`As` preserved through the wrapper) and
  its synchronous pre-flight error; the CLI masks returned errors again at
  the command boundary. Each database secret registers the moment it is
  acquired, before the next fallible operation, and the redactor itself is
  now concurrency-safe with longest-first matching (a short secret can no
  longer shred a longer one it prefixes).
- **Removing swap restores the pre-berth `vm.swappiness`.** berth records the
  live value into `/var/lib/berth/swappiness.pre-berth` before its first
  overwrite (never on re-applies, and never when the drop-in is already
  berth's — no fabricated baselines) and, on `system.swap` removal, restores
  exactly that value as the final sysctl operation of the step, dropping the
  state file only after a successful restore. Hosts provisioned before this
  version have no recorded baseline: removal warns and the value stays until
  reboot. Previously berth's `vm.swappiness=10` silently persisted forever.
- **Swap sizes are capped at 1 TiB at config validation.** An absurd
  `system.swap` used to overflow the byte conversion or fail remotely in
  `fallocate`; now `berth` rejects it locally, in the config, the wizard and
  the step alike.
- The wizard validates the raw config name (no path separators, `..`, or
  leading dot/dash — `servers/../x.yml` can no longer escape the directory)
  and creates the file exclusively (`O_EXCL`), removing a stat-then-write
  race; partial files are cleaned up on write errors.
- The secrets cache write is now crash-durable (fsync of file and directory
  before the promise "cached before the remote effect" is relied upon).

### Changed

- `.env` rendering validates keys (env-identifier grammar) and rejects
  CR/LF/NUL in values; the database dump command shell-quotes the database
  name. Both are defence in depth behind existing config validation; the
  backup script re-renders once on already-provisioned hosts (managed-file
  drift, quoted dump command).

## [0.22.0] — 2026-07-27

### Added

- **Declared server identity (`id:`) and a versioned secret cache.** The
  local cache under `~/.berth/` (database passwords, `APP_KEY` backups, the
  break-glass console password) used to be keyed by hostname alone, so two
  *different* machines reachable through one hostname (NAT / port forwards)
  silently shared — and clobbered — each other's credentials, while a lost
  cache entry could disown a still-usable root-equivalent console password.
  A new optional top-level `id` declares the machine's stable identity (the
  wizard generates one); the cache file is now a versioned envelope recording
  the endpoint it was bound to, and a new `identity` step — always executed,
  `--only` included, before any remote mutation — binds fresh caches,
  upgrades legacy files in place, migrates host-keyed files to the id
  (leaving a tombstone so a stale id-less config fails loudly instead of
  regenerating secrets), and hard-errors on an endpoint mismatch. A
  deliberate endpoint change is re-bound with `--force`; accidental id reuse
  across different servers is refused with both endpoints named. Downgrading
  below this version after an id/envelope exists is not supported.

### Changed

- **`valkey: false` now reconciles instead of abandoning.** The valkey step
  used to vanish from the pipeline when disabled, leaving previously
  provisioned per-site instances running forever. It now always runs: with
  `valkey: false` it stops, disables and removes every berth-managed
  instance (marker-guarded — foreign units are untouched; instance data
  under `/var/lib/berth-valkey/` is kept). Move each application's `.env`
  off the Valkey socket *before* flipping the knob — see the README.
- **Changing `php.version` on a provisioned host is refused loudly.** The
  per-site FPM sockets are version-independent, so the old version's master
  would fight the new one over them — a silent, non-deterministic
  half-state. Both the `accounts` and `php` steps now refuse (not
  bypassable with `--force`) while berth-marked pools of another version —
  or foreign pools bound to berth sockets — remain, with a manual
  maintenance-window migration recipe in the error and the README.

## [0.21.0] — 2026-07-27

### Fixed

- **A broken file owned by the `site` step no longer deadlocks the whole
  pipeline.** `php-fpm -t` and `nginx -t` validate the entire unit, and the
  `php`/`nginx` steps run before `site` — so a broken FPM pool or nginx vhost
  used to fail those earlier steps forever, while fail-fast never let `site`
  re-render the very file at fault (manual removal on the host was the only
  way out; `--only site` refused too because its prerequisites read
  unsatisfied). On a full run the two steps now hand the failure to `site`:
  `php` first proves the fault is outside its own drop-ins (removes them,
  re-validates, restores them — if the unit validates *without* them the
  failure is berth's own rendering and the step still fails loudly), `nginx`
  skips the check-by-removal entirely (removing its sites-include would
  unload every vhost and misattribute the fault), and both skip the reload
  and its stamp, emit a warning and let the pipeline continue. `site` then
  re-renders everything it owns, validates and reloads — one run heals a
  drifted pool/vhost end to end, and a genuinely foreign broken file now
  fails in `site` with the validator's message naming it. Under `--only`
  the old hard failure remains (there is no later `site` to defer to).
  Note the deliberate trade-off: because the run now continues past the
  warning, the steps between `nginx` and `site` (composer, valkey,
  supervisor, appdirs, database, tuning) apply their changes *before* a
  foreign-file failure surfaces at `site` — previously the run stopped
  before them. All of those steps are idempotent and independent of the
  broken unit, but the point at which the error is reported moves later.
- `nginx` is now enabled without being started until its config validates
  (`systemctl enable` + validate + start-or-reload, mirroring the FPM
  pattern): a dead nginx next to a broken vhost used to die in
  `enable --now` before validation could even assign blame.
- The "skipping TLS: domain does not resolve" notice goes through the
  renderers as a proper warning instead of a raw print that bypassed them.

### Added

- Warnings are now part of the provisioning output contract: plain mode
  prints stable `warn  <step>: <message>` lines, the TUI shows a yellow `⚠`
  list. Warnings never change the exit code — a run that healed itself exits
  0, a run that could not still fails at the failing step.

## [0.20.0] — 2026-07-27

### Changed

- **BREAKING: a config file with an unknown or misspelled key no longer
  loads.** `berth` used to ignore keys it did not recognise and quietly apply
  the default, so a typo in something safety-relevant — `cloudflare_only`, a
  backup setting, a per-site policy — left you convinced you had configured
  something berth never read. Unknown keys are now a parse error naming the
  offending key. If a config fails to load after upgrading, the message tells
  you which key to fix or remove.

### Fixed

- **The privileged write path now states and enforces its contract.** Writing
  a file as root is only sound when root controls the whole destination path:
  the temp file is staged next to the destination, so an account that can write
  any component of that path can substitute the staged file (via a hard link it
  keeps) or replace the final name afterwards. Ownership of the content does not
  help — a root-owned file is itself a capability, and an `authorized_keys`
  landing in `/root/.ssh` through a swapped symlink would grant root.

  Every privileged write therefore requires a `root:root` destination whose mode
  is not group- or other-writable, an absolute clean path, and an ancestry in
  which every existing component is a root-owned, non-writable real directory.
  Violations are refused before anything is staged, naming the component, its
  owner and the remedy. Files inside territory an account owns are not written
  this way at all; they are written by that account, as of the previous release.

## [0.19.1] — 2026-07-27

### Fixed

- **A symlink at an account's `~/.ssh` is now refused instead of failing
  mid-run.** The guard added in 0.19.0 checked only the owner, and it
  deliberately does not follow symlinks — so a symlink passed, because a
  symlink's own owner is the account that created it. Provisioning then died
  with a bare `Permission denied` from `install -d` whenever the link pointed
  at something the account cannot write. The guard now also requires the entry
  to be a real directory and names the type it found.

  The refusal deliberately does not offer a `chown`: for a symlink, `chown`
  acts on whatever the link points at, so that advice would re-own the target
  to the account. Removing or moving the entry aside is the fix, and the
  message says so.

  One arrangement that used to work is now refused: a `~/.ssh` symlinked to a
  directory the account can already write (a home on a separate mount, say)
  provisioned successfully before, because the account-run `install -d` simply
  followed the link. berth needs a real directory there, so such a host now
  gets the refusal too — replace the symlink with a directory, or point
  `sites[].user` at an account whose home layout berth manages.

## [0.19.0] — 2026-07-27

### Fixed

- **Closed privilege-escalation races in per-site provisioning.**
  Directories and files inside territory a site user owns — `shared/`,
  `shared/tmp`, `shared/.env`, each account's `~/.ssh`, its `authorized_keys`
  and its database client-auth file (`~/.my.cnf` / `~/.pgpass`) — were created
  and written by root. The safety probe and the mutation are separate
  commands, so a compromised site could swap a path component for a symlink in
  between, by either of two routes: `install -d` follows a directory symlink
  and applies ownership to its target, and the root write path stages its file
  inside the destination directory and hands the result the site user as
  owner. Both are enough to plant an account-owned file in a root-only
  directory and have root read or execute it later. All of these are now
  created and written by the owning account itself, so the operation carries no
  privilege the account does not already have.
- **Root file writes now target an exact path.** `mv` was invoked without
  `--no-target-directory`, so a destination that resolved to a directory moved
  the staged file inside it rather than replacing it. Every remaining root
  write now hits the named path or fails.
- **Root-run directory creation now requires a root-controlled ancestry.**
  berth still creates `deploy_path`, the ACME webroot and each account's
  `/home/<user>` as root; every existing component above them — including `/`,
  and `/home` itself for the account homes — must be a root-owned directory
  that is neither group- nor other-writable, and must be traversable by the
  site user and by `www-data`. Otherwise provisioning refuses, naming the path,
  its owner and its mode — a `/home` on a non-root-owned or group-writable
  mount is therefore refused too. Without this a `deploy_path` such as
  `/srv/apps/site` under a non-root `/srv/apps` remained redirectable, and an
  unsearchable ancestor would have made the step re-apply forever. Not
  bypassable with `--force`.
- Directory modes are now given as five octal digits, which clears any
  setuid/setgid bit. Shorter numeric modes leave those bits untouched on
  directories, so a site user could park its own `shared/` at mode `2700` and
  make the step re-apply on every run without ever converging.

### Changed

- **The ACME webroot is now owned by `root:root`** (previously `www-data`).
  certbot runs as root and writes the challenge files itself; nginx only reads
  and traverses the webroot, which mode `0755` already grants. An unprivileged
  owner could swap `.well-known` or `acme-challenge` for a symlink and
  redirect certbot's root-run writes. Existing hosts converge on the next
  provision — the step re-owns the directory automatically.
- Two states berth used to repair silently now refuse with the exact remedy,
  because the owning account — unlike root — cannot fix them itself:
  an account that is not a member of its own eponymous group
  (`usermod -aG <user> <user>`), and an existing `~/.ssh` owned by somebody
  else (`chown -R <user>:<user> /home/<user>/.ssh`). Both are reported before
  the `accounts` step touches any account home, key or sudoers file (earlier
  steps such as `preflight` and `base` still run first). Hosts provisioned by
  earlier versions are unaffected unless they were hand-edited into one of
  these states.

## [0.18.0] — 2026-07-27

### Changed

- **BREAKING: implicit site users are always derived from the domain** — a
  single-site config without `sites[].user` used to run the site as a shared
  `deploy` account; it now gets the same derived `b_<slug>_<hash>` account as
  multi-site configs, so identity no longer flips when a config grows to two
  sites or shrinks back to one. To keep an existing installation on the old
  account, pin it explicitly (`user: deploy`). On hosts already provisioned
  with the old identity, provisioning refuses loudly with that instruction
  instead of silently re-owning the tree.
- `berth init` always writes an explicit `user:` for every site (the derived
  name when the field was left blank), so the generated YAML shows the
  account your deployer connects as.
- nginx vhosts: dropped the dead `fastcgi_split_path_info` directive — the
  `location ~ \.php$` anchor can never yield PATH_INFO, and nothing read it.
- `-v/--verbose` is now a real verbose mode: plain output additionally shows
  each satisfied step's reason and each applied step's change list (it used
  to merely disable the TUI, exactly like `--no-tty`).

### Added

- **Owner guard for per-site directories** — when `deploy_path`, `shared/`
  or `shared/tmp` already exists but is owned by a different user than the
  configured/derived site user, the `accounts` and `appdirs` steps refuse
  loudly (even with `--force`) with remediation instructions, instead of
  re-owning the tree and orphaning the previous account, deploy key and
  sudoers entry.

### Fixed

- Hostname validation no longer accepts non-ASCII letters that merely
  case-fold into a-z (e.g. U+017F); uppercase site domains still get the
  dedicated "must be lowercase" hint (`host` and `system.hostname` accept
  uppercase as before).
- Package probes (`dpkg -s`) now parse the `Status:` line and require the
  package to be actually installed, so a package removed but not purged
  (dpkg state `rc`) no longer counts as installed and gets reinstalled
  instead of skipped; held-but-installed packages still count as installed.
- `berth init` no longer prints success and then possibly fails on
  `.gitignore`: the vestigial CWD `.gitignore` management was removed
  entirely — secret caches live under `~/.berth` (never in the working
  directory) and the generated YAML is secret-free by design.

## [0.17.0] — 2026-07-26

### Added

- **Five `tuning.*` parity knobs** — `mariadb_log_file_size`,
  `mariadb_tmp_table_size` (drives both `tmp_table_size` and
  `max_heap_table_size`), `mariadb_max_connections`,
  `mariadb_max_allowed_packet` (capped at MariaDB's 1G ceiling, which the
  server would otherwise enforce by silent truncation), and
  `php_fpm_max_children` (every site's pool, default 10). The MariaDB knobs
  are unset-by-default: an empty knob renders no directive and the engine's
  stock default stays in force — existing hosts see zero drift and no
  restart until a knob is set.

### Fixed

- **"Written but not reloaded" is now detected and healed** — a crash (or a
  lost SSH transport) between writing a config file and reloading its service
  used to leave the service running the OLD configuration forever while every
  later run reported green: fail2ban jailing port 22 instead of `ssh.port`,
  sshd on a stale drop-in, nginx without a just-enabled origin lockdown,
  PHP-FPM on old pools or tuning. berth now records a per-unit stamp under
  `/var/lib/berth/` after every successful reload and reports the step
  unsatisfied while a managed file is newer than the stamp. The first run
  after upgrading performs one graceful reload of nginx, PHP-FPM, fail2ban
  and ssh (the stamps do not exist yet); no restarts, no downtime.
- **A dead PHP-FPM is detected and started** — `php-fpm -t` validates syntax
  even with the daemon down, so every step reported green while the host
  served 502s. The `php` step now requires the unit active and starts it
  when it is not (boot enablement stays apt's business). A stopped sshd is
  likewise detected and started (validated first) by the `hardening` step —
  before its anti-lockout gate, which could never have healed it.
- **The scheduler crons are no longer silently inert** — the `site` step now
  installs/enables the cron daemon before writing scheduler entries (as
  `backups` already did) and reports unsatisfied while the daemon is down.
  The `site` step also verifies each vhost's `sites-enabled` symlink and
  that the stock FPM `www` pool stays disabled.
- **Tenant directory MODES are re-checked, not just ownership** — a drifted
  `deploy_path` mode (say 0755) silently broke tenant isolation while the
  ownership-only probe stayed green; owner, group and mode now all converge.
- **Deploy-key installations are verified for completeness** — a missing
  `.pub` is derived from the private key (never regenerated) and a missing
  `known_hosts` entry re-triggers the host scan; previously only the private
  key was probed and `berth site key` could send the operator to a no-op
  `berth provision`.
- **Spurious MariaDB/Valkey restarts in some timezones** — the config-loaded
  probe parsed `systemctl`'s human-readable timestamp with `date -d`, which
  fails on zone abbreviations like AEST/ACST and forced a restart on every
  run; it now uses `systemctl show --timestamp=unix` (no parsing at all).
- **A git repository on a nonstandard SSH port now works** — the known_hosts
  entry is stored and probed under the `[host]:port` token and the scan uses
  `ssh-keyscan -p`; previously the port was silently dropped and the first
  deploy failed host-key verification.
- **Removing a site from the YAML now removes its served artifacts** — the
  next run deletes the site's nginx vhost (+ enabled symlink), PHP-FPM pool
  and scheduler cron (marker-guarded, foreign files untouched) and reloads
  the services, closing the audit finding where a removed tenant stayed
  publicly served with every run green. `--dry-run` previews every planned
  removal. Data and access — database, DB user, OS account, sudoers, deploy
  key, `deploy_path`, certificates — are deliberately kept; the README
  documents the manual removal procedure. For Let's Encrypt sites
  `certbot delete --cert-name <domain>` is a required follow-up — the
  retained lineage keeps a webroot renewal job whose challenge now lands on
  the wrong vhost, so `certbot.timer` fails repeatedly until it runs. With
  implicit (derived) site users, pin `sites[].user` on every surviving site
  before shrinking to a single one — the lone survivor otherwise flips to
  the legacy `deploy` identity, and the next run re-owns its tree and mints
  a new deploy key.
- **Scheduler crons moved to `/etc/cron.d/berth-site-<pool>`** — the old
  `berth-<pool>` form of a domain literally named `backup-…` fell inside the
  backup-cron sweep's namespace and could be deleted or collide with another
  domain's backup cron. Existing crons migrate automatically on the next run
  via one atomic rename — at no instant do both the old and new file exist,
  so `schedule:run` never double-fires during the migration.
- **Removing the last Supervisor program now takes effect on an
  active-but-disabled supervisord** — the post-removal `reread`/`update` was
  gated on the unit being enabled too, letting a running worker keep
  executing removed code.
- **Overly long domains are rejected at validation, not mid-provision** — a
  still-RFC-valid domain longer than 77 characters overflows the kernel's
  107-byte unix-socket path budget for the per-site Valkey socket (the
  PHP-FPM socket follows at 88, cron/unit filenames much later at NAME_MAX),
  so provisioning failed at socket creation after nginx and PHP-FPM were
  already reloaded. `berth provision` now refuses the config up front,
  stating the limit and the reason; the cap includes the Valkey budget even
  while `valkey` is off, so a valid config never breaks the day the knob is
  switched on.
- **`cloudflare_only` now locks down every content location** — favicon.ico,
  robots.txt and `/build/assets/` were reachable directly from origin while the
  lockdown was on; they are now guarded like the app and PHP locations (the
  ACME challenge path stays open so certificate issuance/renewal still works).
- **The PHP location gates on file existence** (`try_files $uri =404;`) so only
  an existing PHP script is used as `SCRIPT_FILENAME`; a missing `.php` URI
  follows the existing front-controller 404 path. Both nginx fixes change the
  managed vhost template, so existing vhosts re-render once on the next run
  (detected as drift, validated with `nginx -t`, reloaded) and then stay
  stable.
- **The composer installer runs from a private temporary directory** instead of
  a fixed world-writable `/tmp` path, closing a predictable-path/TOCTOU window.

### Changed

- **berth now keeps per-unit reload stamps in `/var/lib/berth/`** (root-owned,
  0755) — the on-host state backing the written-but-not-reloaded detection.
  **After upgrading, run one full `berth provision` first**: the stamps do not
  exist yet, so `--only <step>` can refuse on an unsatisfied prerequisite
  until that first full run creates them.
- **CI supply-chain and coverage hardening** — GitHub Actions are pinned to
  commit SHAs (the release workflow holds `contents: write`, so a hijacked
  mutable action tag could have tampered with published binaries), the CI
  workflow can be started manually (`workflow_dispatch`) when the
  `pull_request` trigger fails to fire, the integration suite now proves
  per-site routing with Host-header/SNI probes for every configured site,
  and the `visudo -cf` sudoers gate is pinned by unit tests.
- **Removed the unused `env.tmpl` template** and its golden test (the `.env`
  file is built programmatically via `secret.EnvFile`, not from this template).

## [0.16.0] — 2026-07-26

### Changed

- **`deploy_path` validation is stricter** — the path must now be canonical
  (no trailing slash, no `.`/`..` segments), at least two components deep, and
  outside system trees: under `/var` only a subdirectory of `/var/www` is
  allowed, and `/home` is rejected outright. Two sites may no longer nest one
  `deploy_path` inside another. Previously `deploy_path: /etc` validated and
  the root-run `install -d` handed the tenant ownership of the existing
  directory (a path to full compromise); a `/home/<user>/…` path additionally
  could never be served (nginx cannot traverse the `0700` home) and let the
  tenant symlink-swap the directory to root. Conventional layouts
  (`/var/www/<domain>`, `/srv/…`, `/opt/…`) are unaffected.
- **`appdirs` refuses a symlinked deploy target** — before creating a site's
  directories, berth now verifies that no component of the deploy tree or the
  ACME webroot is a symlink. Without this, migrating a `deploy_path` to a
  descendant of the site's own prior (tenant-owned) directory let a tenant plant
  a symlink that root's `install -d` would follow and chown, reaching root. The
  path validation cannot catch this (the new path is valid and the old one has
  left the config), so the guard is a runtime check.
- **The local secret cache moved from `./.berth/` to `~/.berth/`** and is now
  guarded by a per-host lock. Anchoring it under `$HOME` means it is found
  regardless of the working directory (break-glass lock-back and the
  re-seed-after-`.env`-loss flow depend on this), and the lock stops two
  concurrent runs against the same host from lost-updating it. **There is no
  automatic migration:** an old `./.berth/` is simply ignored — berth re-seeds,
  reusing secrets from each host's live `shared/.env`. A console password set
  by a pre-move berth loses its ownership marker with the old cache, so
  `break_glass: false` will leave it untouched — lock it manually with
  `passwd -l berth` if needed.

### Fixed

- **Switching `database.engine` now fails loudly instead of reporting green**
  — when a site's seeded `shared/.env` carries a `DB_CONNECTION` that disagrees
  with the configured engine (or, on an existing `.env`, lacks the key
  entirely), both Check and Apply refuse with a pointed error before installing
  anything: the app would otherwise keep talking to the old engine while
  backups dump the empty new one. `--force` does not override; migrate the data
  and update the env, or revert the engine.
- **A staging certificate no longer survives production runs** — the TEST_CERT
  annotation in `certbot certificates` is now honored: a run without
  `--ssl-staging` that finds a staging certificate re-issues it against the
  production CA (explicit `--server` + `--force-renewal`) instead of reporting
  "valid certificates present" forever. Issuance pins `--cert-name <domain>` so
  the correct lineage is read and written. A staging run never replaces a
  production certificate, and a staging replacement blocked by a DNS mismatch
  fails loudly rather than drifting.
- **`certbot.timer` is now verified and enabled on every Let's Encrypt run** —
  previously the renewal timer was enabled only right after issuing a
  certificate, so a run that left an existing certificate untouched (e.g. a
  near-expiry production certificate under `--ssl-staging`) could report success
  while automatic renewal was disabled. Check now reports the inactive timer and
  Apply enables it whenever certbot is installed.
- **The Laravel `APP_KEY` is kept in sync with `shared/.env` instead of
  regenerated** — the DB password was synced to the local cache every run but
  the APP_KEY was only minted on first seed and never cached, so an existing
  install got no protection and a lost `.env` re-seeded with a NEW key,
  silently and permanently breaking decryption of encrypted-at-rest data. It is
  now read from the `.env` when present, recovered-or-generated when absent, and
  cached beside the password. The `database` step also verifies the local cache
  holds each site's credentials and APP_KEY backup and backfills them on
  existing installations.
- **The break-glass console password is validated before `chpasswd`** — a
  tampered cache value with a newline could otherwise inject a second `chpasswd`
  record and overwrite root's password.
- **Uppercase domains are rejected** — they passed the case-insensitive
  hostname check but broke the case-sensitive certificate lineage match and 443
  vhost file paths.

## [0.15.0] — 2026-07-25

### Changed

- **sshd hardening now enforces the effective configuration** — the managed
  drop-in moved to `/etc/ssh/sshd_config.d/00-berth.conf` so it wins OpenSSH's
  first-value-wins ordering against image drop-ins (e.g. cloud-init's
  `50-cloud-init.conf` re-enabling password auth), it additionally sets
  `KbdInteractiveAuthentication no`, and both Check and Apply verify via
  `sshd -T` that the global directives win in the configuration sshd loads —
  a foreign override fails the run loudly naming candidate files, as does a
  non-empty `SSHD_OPTS` in `/etc/default/ssh` (command-line options would
  bypass what berth verifies; `Match` blocks are out of scope). The legacy
  `berth.conf` drop-in is migrated away automatically.
- **Managed-file detection requires the exact marker line** — a foreign file
  whose first line merely starts with the marker (e.g.
  `# managed by berth-backup`) is no longer treated as berth-managed, so it
  can neither be overwritten without `--force` nor removed by drift cleanup.
- **Valkey is now one instance per site** — the shared, unauthenticated
  `valkey-server` on 127.0.0.1:6379 (a cross-tenant hole: logical DBs have no
  access control) is replaced by per-site instances running as each site's OS
  user, reachable only via a unix socket in a 0700 directory, with no TCP
  listener. The stock `valkey-server.service` is disabled, the legacy tuning
  drop-in migrated away, and instances for removed sites are swept (their
  `/var/lib/berth-valkey/<pool>` data directories are left in place —
  cache-class data, remove manually if desired). Fresh
  `.env` seeds point `REDIS_HOST` at the socket (`REDIS_PORT=0`, cache in its
  own logical DB); `REDIS_DB` allocation and `REDIS_PREFIX` are gone. The
  `tuning.valkey_maxmemory*` knobs now cap each instance. **Existing hosts:**
  the stock service gets disabled on the next provision, but `shared/.env` is
  seed-if-absent and never rewritten — update each site's `REDIS_*` values to
  the new socket manually (or remove `.env` to re-seed) before re-running.

## [0.14.0] — 2026-07-24

### Added

- **Break-glass console access** — opt-in `system.break_glass`: gives the
  `berth` account a generated password (stored locally in
  `.berth/<name>.secrets.json`) so the provider's console/VNC works when SSH
  is down; without it every berth-managed account is locked and only rescue
  mode remains. sshd keeps `PasswordAuthentication no`, so no network login
  path opens; the berth account has full sudo, so treat the cached password
  as a root credential. Turning the knob off locks back the password berth
  set (ownership is tracked via the local cache entry, which locking removes;
  a password berth did not set is left alone), and an existing usable
  password is reused, never rotated. Available in `berth init`.
- **Integration coverage for the v0.13 features and break-glass** — the live
  suite now asserts the static hostname + the exactly-one marked `127.0.1.1`
  alias, per-site client DB credentials by actually logging in with no inline
  credentials, deploy-key pairs for repository sites (including that the
  public half re-derives from the private one), the slow query log
  end-to-end (the variables alone read ON even on a host hit by the
  silent-off bug fixed in 0.13.0; with a threshold of at most 5 s a marker
  query must actually land in the log), and the berth account's
  console-password posture in both directions.

## [0.13.0] — 2026-07-24

### Added

- **Declarative static hostname** — opt-in `system.hostname`: sets the
  hostname via `hostnamectl` and maintains a berth-marked `127.0.1.1` alias
  line in `/etc/hosts` (Debian convention, so sudo resolves the name without
  DNS). Empty = berth never touches the hostname. Available in `berth init`.
- **Per-site DB client credentials** — the database step now seeds the site
  user's `~/.my.cnf` (MariaDB) / `~/.pgpass` (PostgreSQL) alongside
  `shared/.env` — seed-once, never rewritten — so `mariadb`, `mariadb-dump`,
  `psql` and `pg_dump` run as the site user without pasting the password.
  Already-provisioned hosts gain the file on their next apply.
- **MariaDB slow query log** — opt-in `tuning.mariadb_slow_query_log` with
  `tuning.mariadb_long_query_time` (default 2 s), rendered into the managed
  tuning drop-in; logs to `/var/log/mysql/mariadb-slow.log`. berth creates
  `/var/log/mysql` itself (Debian 13 logs to the journal and no longer ships
  the directory; when it is missing at startup mariadbd silently disables
  slow logging for the whole process) — the distro logrotate already covers
  `/var/log/mysql/*.log`. Off by default with a byte-identical render, so
  existing hosts see no drift. Available in `berth init`.
- **`berth site key <server> [domain]`** — prints each site's git deploy
  public key (generated at provision time for sites with `repository:`),
  ready to paste into the repo host's deploy-key settings. Read-only.

## [0.12.0] — 2026-07-24

### Added

- **PHP-FPM tuning** — new `tuning.php_*` knobs rendered into one managed,
  FPM-only drop-in (#36): `php_memory_limit` (default `256M`),
  `php_upload_max` (default `32M` — the max single-file upload;
  `post_max_size` and nginx `client_max_body_size` are derived slightly
  larger so a file of exactly that size actually uploads),
  `php_max_execution_time` (default `30`, capped at 300 s — long work belongs
  in queue workers) and `php_max_input_vars` (default `1000`), plus an
  unconditional `expose_php = Off`. The CLI SAPI keeps Debian's stock
  unlimited values, so queue workers and artisan runs are unaffected.
- **Declarative system timezone** — opt-in `system.timezone` (#39): empty
  means berth never touches (or probes) the zone; setting it runs
  `timedatectl set-timezone` and restarts cron — whose schedule is
  wall-clock-sensitive — installing cron first if the image lacks it, and
  reverting the zone automatically if the cron restart fails so re-runs
  retry. Available in the `berth init` wizard.
- **Live-harness coverage** for the new knobs (#38, #39): the integration
  suite now asserts the effective FPM values via `php-fpm -i`, the derived
  nginx body cap in every vhost, and the system timezone.

### Changed

- **berth no longer forces UTC.** The `base` step used to run
  `timedatectl set-timezone UTC` unconditionally on every apply (a v1
  leftover its own checks never verified). The timezone is now owned solely
  by `system.timezone`: fresh provisions keep the image's zone unless the
  knob is set. To keep the old behavior, set `system: { timezone: UTC }`
  explicitly (#39).

### Fixed

- Host-key verification errors and the TOFU prompt now name the presented
  key type (e.g. `ecdsa-sha2-nistp256`), and both `ssh.fingerprint` recipes
  (README and `examples/`) scan **all** key types instead of hardcoding
  ed25519 — a pin taken from the wrong `ssh-keyscan` line used to produce a
  confusing false mismatch against a genuine server (#37).
