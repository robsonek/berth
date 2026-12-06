# berth

> Prepare a fresh Debian 13 server for your Laravel app — ready for Deployer PHP.

**berth** is a command-line tool that provisions a freshly installed Debian 13
(Trixie) VPS into a production-ready web server for Laravel applications. It
connects over SSH and applies an idempotent pipeline (nginx, PHP-FPM, MariaDB,
Valkey, Supervisor, firewall, TLS, hardening), leaving the server ready for a
separate deployer ([Deployer PHP](https://deployer.org)) to ship code.

A *berth* is the prepared place where a vessel docks: berth readies the server,
then the deployer brings the code alongside.

berth targets Laravel 13. The `shared/.env` it seeds for a site selects Laravel's own connection for the configured engine — `mariadb` (the dedicated MariaDB connection Laravel has shipped since version 11) or `pgsql` — so production generates the same SQL as tests that run on that connection.

## Install

Prebuilt binaries are published for Linux, macOS, and Windows (amd64/arm64) on
the [Releases](https://github.com/robsonek/berth/releases) page — notable
changes are summarized in [CHANGELOG.md](CHANGELOG.md). No runtime is
required. Download the archive that matches your OS and architecture, extract
the `berth` binary, and put it on your `PATH`.

```bash
# example (Linux amd64) — replace VERSION with the release you downloaded
tar -xzf berth_VERSION_linux_amd64.tar.gz
chmod +x berth && sudo mv berth /usr/local/bin/
berth --version
```

On Windows, download the `.zip` archive for your architecture, extract
`berth.exe`, and add its location to your `PATH`.

## Usage

```bash
berth init                            # interactive wizard → servers/<name>.yml
berth provision servers/<name>.yml    # provision the server (idempotent)
berth provision servers/<name>.yml --dry-run   # preview changes only
berth provision servers/<name>.yml --no-tty    # plain output, no live TUI (CI, scripts)
berth site key servers/<name>.yml [domain]     # print each site's git deploy public key
```

`provision` also takes `--only <step>` to run a single phase, `--force` to
overwrite resources berth does not manage, `--allow-downgrade` to roll a host
back to an older berth deliberately (see [Version floors](#version-floors)), and
two TLS switches — `--ssl-staging` and `--skip-ssl` — both explained with the
certificate handling further down.

### Checking a fleet

`berth status` probes servers read-only and reports what is actually on them.
It never changes a server's configuration, data, packages, services or
certificates — repair is an explicit `berth provision <config>`.

```bash
berth status                      # every config in ./servers
berth status servers/prod.yml     # one host
berth status --drift              # add the full read-only Check sweep (slow)
berth status --offsite            # also query the offsite restic repository
berth status --timeout 5m         # per-host budget (default 1m, 10m with --drift)
berth status --json | jq '.hosts[] | select(any(.sites[]? | .cert, .aliases[]?.cert; .days_left != null and .days_left < 30))'
```

`--drift` additionally runs the same validators a provisioning run does. A few
probes leave a line in a service log or the journal; no configuration, data,
packages, services or certificates change. A drift scan also takes the host's
session lock, so it does not run while another berth session holds the host —
see [One berth session per host](#one-berth-session-per-host).

A drift scan also shows what a step has to say although nothing is drift: a
pending reboot, or services still running a library that a package upgrade
replaced and that berth does not restart (see
[After a package upgrade](#after-a-package-upgrade)). Each such warning is a
`! <step>: …` line under the host and a `warnings` list on the step in
`--json`. They never count as drift and never change the exit code.

Host-key verification is strict: only a pinned `ssh.fingerprint` or an existing
`known_hosts` entry is accepted. There is no trust-on-first-use prompt, because
hosts are probed concurrently and a routine read-only command is the wrong
place to be asked to trust a new key.

The exit code reflects whether probing succeeded — an unreachable host, a
partial probe failure, or an aborted drift scan. It does **not** reflect
whether anything needs attention: an expiring certificate is data, so filter it
with `--json`.

One caveat: for PostgreSQL the service column reflects Debian's umbrella
`postgresql` unit, which can stay active while an individual cluster is down —
it is not a cluster health check.

## Highlights

- **Single, dependency-free binary** for Linux, macOS, and Windows — no runtime
  to install on your machine or the server (beyond SSH).
- **Idempotent** — safe to re-run; it only fills in what is missing.
- **Declarative** — a server is described by a version-controllable, secret-free
  config file.
- **Safe by default** — anti-lockout SSH hardening, automatic security updates,
  a tuned fail2ban jail, HSTS, a least-privilege deploy account, secret
  redaction, and explicit host-key verification.

## How it works

`berth init` walks you through an interactive wizard and writes a per-server
config. `berth provision <server>` then connects over SSH and brings the host to
the desired state through an ordered pipeline of idempotent steps. Re-running is
always safe; `--dry-run` shows what would change. berth keeps per-unit reload
stamps under `/var/lib/berth/`, so a run interrupted between a config write and
the service reload heals on the next run. Only one berth session works on a
host at a time (see [One berth session per host](#one-berth-session-per-host)).

## Configuration reference

A server is one YAML file in `servers/<name>.yml`. `berth init` can generate
**any** of the configs in this README interactively — the advanced sections
(fail2ban, tuning, swap/sysctl/timezone, Cloudflare-only lockdown, extra apt
repos/packages, and backups, plus per-site queue/daemons and
scheduler/Cloudflare/backups overrides) sit behind
optional prompts, so the common path stays short — or you can write the file by
hand (`berth init` does not ask for the `firewall:` block, `sites[].aliases` or
`nginx.reject_unknown_hosts`; write those by hand). Ready-to-copy
starting points live in [`examples/`](examples/) — e.g.
`cp examples/minimal.yml servers/myserver.yml`. Every field, with its default
and accepted values:

```yaml
id: myserver-1a2b3c4d          # required — stable machine identity (see below)
requires_berth: v1.3.0         # required — oldest berth release this config works with (see below)
host: 203.0.113.10             # required — server IP or DNS name

ssh:
  user: root                   # default root — the login user berth connects as
  port: 22                     # default 22
  key: ~/.ssh/id_ed25519       # path to your private SSH key
  fingerprint: ""              # optional host-key pin "SHA256:…"; empty = trust
                               # on first connect (TOFU, confirmed interactively).
                               # Pin it to defeat MITM — list ALL key types
                               # (add -p PORT when ssh.port is not 22; scan from
                               # a trusted network or use the provider console):
                               #   ssh-keyscan HOST | ssh-keygen -lf -
                               # and pin the type berth reports in its TOFU
                               # prompt / mismatch errors (e.g. ecdsa-sha2-nistp256).

php:
  version: "8.5"               # 8.2 | 8.3 | 8.4 | 8.5 | 8.6
  source: auto                 # auto | sury | debian  (Debian ships 8.4; Surý → the others)

composer:
  auto_update: true            # a daily cron keeps Composer on the newest stable release;
                               # false = berth removes its cron and never updates Composer

nginx:
  source: debian               # debian | nginx  (nginx.org mainline; needed for HTTP/3)
  gzip: true                   # compress HTML/JSON/CSS/JS responses, dynamic PHP output included;
                               # false = leave gzip to the stock nginx.conf
  reject_unknown_hosts: false  # true = refuse requests for names no site serves, bare IP
                               # included (see "Refusing unknown names"); needs berth >= v1.3.0

database:
  engine: mariadb              # mariadb | postgres   (server-wide)
  source: debian               # debian | mariadb (MariaDB) | pgdg (PostgreSQL)

valkey: false                  # one Valkey instance per site (cache/session/queue)
valkey_queue: false            # a second, dedicated Valkey instance per site for the app
                               # queue (noeviction + AOF); requires valkey: true
queue: false                   # server-wide default: a queue:work worker on every site
workers: dormant               # dormant (default) | running — berth starts the
                               # Supervisor programs and they come back after a
                               # reboot (per site; see "Running programs")
scheduler: true                # install the Laravel scheduler cron (per site)
cloudflare_only: false         # opt-in: refuse non-Cloudflare requests (per site)

fail2ban:                      # optional — omit the block to use these defaults
  bantime: 1h
  findtime: 10m
  maxretry: 5

firewall:                      # optional — omit the block for the default: ufw on with SSH + 80/443
  enabled: true                # false = berth keeps ufw DISABLED (fail2ban and the sshd hardening stay)
  allow:                       # extra inbound rules berth owns (see "Firewall rules" below)
    - name: zabbix             # required, unique, ^[a-z0-9-]{1,32}$ — the ufw comment is berth:<name>
      port: 10050              # required, 1-65535, one port
      proto: tcp               # tcp (default) | udp
      from: 203.0.113.10       # optional IPv4/IPv6 address or CIDR, canonical spelling; omitted = any

tuning:                        # optional — omit any field to keep its default
  valkey_maxmemory: 256mb
  valkey_maxmemory_policy: allkeys-lru   # any Valkey eviction policy
  valkey_queue_maxmemory: 256mb          # the queue instance's cap (its policy is always noeviction)
  mariadb_innodb_buffer_pool: 256M
  mariadb_slow_query_log: true # default off; log queries slower than the threshold
  mariadb_long_query_time: 2   # seconds (default 2); needs the slow log on
  mariadb_log_file_size: 1G    # innodb redo log, 4M-512G; omit = engine default (96M)
  mariadb_tmp_table_size: 128M # sets tmp_table_size AND max_heap_table_size; omit = engine default (16M)
  mariadb_max_connections: 256 # 10-100000; omit = engine default (151)
  mariadb_max_allowed_packet: 64M # max 1G; omit = engine default (16M)
  php_memory_limit: 256M
  php_upload_max: 32M          # max single-file upload; body caps derived
  php_max_execution_time: 30   # seconds, 1-300
  php_max_input_vars: 1000     # 1-1000000
  php_fpm_max_children: 16     # pm.max_children of every site pool, 4-10000 (default 10)

system:                        # optional host-level OS provisioning — all default off
  swap: 2G                     # default off when absent; positive integer + M / G
                               # (e.g. 512M, 2G) → creates /swapfile + vm.swappiness=10
  sysctl: true                 # default false; writes a conservative web/DB sysctl drop-in
  timezone: Europe/Warsaw      # default off when absent; sets the SYSTEM zone (logs,
                               # cron) via timedatectl and restarts cron — berth's cron
                               # jobs (e.g. the backups schedule) run in local time, so
                               # changing the zone shifts when they fire. PHP/Laravel
                               # keep their own timezone settings (date.timezone /
                               # app.timezone) — this field is about system logs.
  hostname: web-1.example.com  # default off when absent; sets the static hostname
                               # (hostnamectl) and keeps a 127.0.1.1 alias line in
                               # /etc/hosts so sudo resolves the name without DNS
                               # (an equivalent line written by cloud-init counts)
  break_glass: true            # default off; give the berth account a console
                               # password (saved to ~/.berth/<name>.secrets.json) for
                               # provider console/VNC access when SSH is down —
                               # sshd keeps password logins disabled either way

backups:                       # optional opt-in local backups — off by default
  enabled: true                # server-wide default (off unless set)
  retention_days: 7            # prune dumps older than N days (default 7; 1–3650)
  schedule: "30 3 * * *"       # 5-field cron, run as root (default 03:30 daily)

apt:                           # optional extra third-party apt repos & packages,
                               # and the upstream update policy
  repos:                       # (see "Extra apt repositories & packages" below)
    - name: signal-cli         # ^[a-z0-9][a-z0-9-]{0,31}$ — lands on the host as
                               # /etc/apt/sources.list.d/berth-<name>.list + keyring
      uri: https://packaging.gitlab.io/signal-cli    # https:// only
      suite: signalcli
      components: [main]       # optional, defaults to [main]
      key_url: https://packaging.gitlab.io/signal-cli/gpg.key   # https:// only
      fingerprint: 02BD5FB7BA4650D50ED69002797DFE3F4F80269B     # required — full
                               # 40-hex signing-key fingerprint, verified on fetch
  packages: [signal-cli-native, htop]   # extra packages — install-only, berth
                               # never uninstalls a name you remove from the list
  upstream_updates: auto       # auto (default) | manual — manual keeps berth's own
                               # upstream repos (Surý, nginx.org, MariaDB, PGDG) out
                               # of unattended-upgrades (see "Controlled upstream update")

sites:                         # one or more
  - domain: app.example.com            # required
    deploy_path: /var/www/app          # required — absolute path
    user: app                          # optional — derived from the domain when
                                       # omitted (pin it to choose the account name)
    repository: git@github.com:acme/app.git   # optional — SSH git URL only; berth
                                       # generates a per-site deploy key for it
                                       # (print it with `berth site key`)
    repository_key: ~/keys/app-deploy  # optional, requires repository — install this
                                       # local private key as the deploy key instead
                                       # of generating one (see "Deploy key from a file")
    database: { name: app, user: app }        # per-site DB (required for every site)
    ssl: true
    ssl_mode: selfsigned               # letsencrypt (default) | selfsigned —
                                       # cloudflare_only requires selfsigned (or ssl: false)
    ssl_email: admin@example.com       # required with letsencrypt
    http3: false                       # requires ssl: true + nginx.source: nginx
    scheduler: true                    # per-site override of the server default
    workers: running                   # per-site override of the server default
    cloudflare_only: true              # per-site override of the server default
    backups: false                     # per-site override of the server default
                                       # (nil/absent = inherit backups.enabled)
    queue:                             # tune this site's worker (omit = server default)
      driver: work                     # work (default) | horizon | none (opt out)
      processes: 4                     # numprocs
      connection: redis
      queue: default,emails
      tries: 3
      timeout: 90
      sleep: 3
      max_memory: 256                  # MB
    daemons:                           # arbitrary long-running Supervisor programs
      - { name: reverb, command: php artisan reverb:start, processes: 1 }
    aliases:                           # optional — more names served by this site, one
                                       # certificate per group (see "One site, several
                                       # domains"); needs berth >= v1.3.0
      - names: [shop.example.net, www.shop.example.net]   # the first name is the group's identity
        ssl_mode: selfsigned           # optional — letsencrypt | selfsigned; omit = the site's ssl_mode
```

Generated passwords are cached in `~/.berth/` (the secrets file is mode 0600)
and reused across runs — never rotated. The `APP_KEY` backup covers
berth-seeded keys (`base64:` + 32 bytes); a live key in any other shape is
treated as operator-managed — left alone and simply not backed up — while a
malformed key already in the local cache makes berth refuse loudly rather
than propagate it. The thematic sections below explain each area in depth.

### Server identity (`id:`)

The local secret cache is keyed by `id` — a **required** field (`berth init`
has always generated one; a config predating this requirement keeps working
after you add the id it was implicitly using, i.e. one already recorded in a
tombstone, or a fresh one if the machine was only ever host-keyed). Two
*different* machines reachable through one hostname on different ports must
have *different* ids (or they would share database passwords, `APP_KEY`
backups and the break-glass console password), while one machine addressed by
several configs must use the *same* id in all of them — and, in this version,
the same current `host:port`. Rules:

- `id` is a stable, immutable machine identity, not a display name. Renaming
  it is refused: the host's tombstone records which id owns the cache, and a
  mismatch would orphan the old id's secrets (including the console-password
  ownership marker). Either restore the recorded id, or migrate deliberately
  by renaming `~/.berth/<old-id>.secrets.json` to `<new-id>.secrets.json` and
  updating the tombstone.
- Adding an `id` to an already-provisioned config migrates the cache file
  automatically and leaves a tombstone at the old host-keyed path, so any
  stale config still lacking the `id` fails loudly instead of silently
  regenerating (or disowning) secrets — add the same `id` there too.
- The cache records the endpoint it was bound to. A mismatch is a hard error:
  if it is a *different* server, give it its own `id`; if the endpoint really
  changed, update every config sharing the id first, then re-bind once with
  the narrow form `berth provision <config> --only identity --force`. Under
  `--only`, `--force` applies to the target step alone (the always-run steps
  ahead of it run unforced), so the narrow form authorizes exactly the
  re-bind and a forced run of any *other* step can never re-bind the cache as
  a side effect — while a bare `--force` (full run) would ALSO authorize
  overwriting unmanaged files in every other step. Endpoint metadata is an
  operator-error tripwire, not authentication — SSH host-key verification is
  unaffected and never bypassed.
- Downgrading berth below this version after an `id`/envelope exists is not
  supported (older binaries reject both the config key and the cache format).

### Minimum berth version (`requires_berth:`)

Every config declares the oldest berth release it works with, e.g.
`requires_berth: v1.0.0`. Raise it when the config starts relying on a key or
a behavior introduced by a newer release.

- It is **required**. A config without it does not load; the error names the
  line to add (with this binary's version).
- berth checks it right after reading the file, before parsing the rest: a
  binary older than the declared release refuses the config with
  `requires berth >= vX.Y.Z, this binary is …`. A config written for a newer
  berth therefore tells you to upgrade instead of listing keys this binary
  does not know.
- Both spellings are accepted, `v1.0.0` and `1.0.0` (release binaries report
  their version without the `v`, `make build` with it). Nothing else is: no
  partial version, no pre-release or `git describe` suffix.
- `berth init` writes the version it is itself (a `make build` binary a few
  commits past a tag writes that tag).
- A development build (`go build`, version `dev`) still requires the key but
  skips the comparison. Its `berth init` writes no `requires_berth` and says
  so: add the line by hand before provisioning.
- berth v0.36.0 and older do not know the key and reject it as unknown. Going
  back to such a binary deliberately means removing the line from the config.

### Deploy key from a file (`repository_key:`)

For a site with a `repository`, berth generates an ed25519 deploy key on the
host (`/home/<user>/.ssh/id_ed25519`) the first time, and you register its
public half at the git host. When the git host already trusts a key you keep
(for example the deploy key of a server being replaced), point
`repository_key` at that local private key instead. The `accounts` step then
installs it:

- The key is read and parsed on your machine before berth probes the host.
  A missing file, a file that is not a private key, or a passphrase-protected
  key stops the run (a deploy key must work unattended). So the file must
  exist at that path on **every** workstation that provisions this server or
  runs `berth status --drift` against it, not only on the one that first
  installed the key.
- When the site user has no key yet, berth writes the private key (mode
  0600) and its `.pub` (0644, with the `<user>@<git-host>` comment a generated
  key gets) as the site user. The key travels on stdin, never on a command
  line, and is never logged.
- When the host already holds the same key, the step is satisfied once its
  `.pub` carries that key too; a missing `.pub`, or one left holding another
  key, is rewritten (the private key is not touched). When it
  holds a different key, berth refuses and names both SHA256 fingerprints. To
  replace it, re-run with `--only accounts --force`. `--force` applies to the
  whole step, so this also lets `accounts` overwrite its other files that
  berth did not write, such as an operator's `authorized_keys`; a bare
  `--force` extends that to every step. The replaced key stops working
  wherever it is registered.
- Without `repository_key`, nothing changes: berth generates a key when there
  is none and never replaces one.

The git host's `known_hosts` entry is scanned exactly as for a generated key.

## Versioning

From 1.0.0 berth follows [Semantic Versioning](https://semver.org). A **major**
release is one that can break an existing config, a script or a provisioned
host; a **minor** release adds capability (config keys, commands, flags, files
on the host); a **patch** release fixes bugs.

Covered — an incompatible change to any of these needs a new major:

- **The config file:** its keys, the values they accept, and what berth does
  when a key is left out. A changed default would change every host whose
  config does not set the key.
- **The command line:** commands, flags, the step names `--only` accepts, and
  the exit status — 0 on success, non-zero on failure. For `berth status`,
  non-zero means a host could not be fully probed; drift, an expiring
  certificate or a stale backup is an answer and keeps it 0.
- **`berth status --json`:** field names and their meaning. A minor release may
  add fields, so ignore the ones you do not know.
- **What berth leaves on a host for later binaries to read back:** the managed
  marker (`# managed by berth`, `; managed by berth` in INI files),
  `/var/lib/berth/version-floor`, `/var/lib/berth/session.lock` and the
  `flock(2)` lock taken on it, `/var/lib/berth/manifest`, the names and paths
  berth derives for each site (site users, PHP-FPM pools and sockets,
  Supervisor programs, Valkey units and sockets, the deploy key
  `/home/<user>/.ssh/id_ed25519` whose public half `berth site key` prints, the
  certificate directories `/etc/letsencrypt/live/<domain>` and
  `/etc/ssl/berth/<domain>`, and the same two under an alias group's first
  name), and the `berth:<name>` comment on its firewall rules.
- **The local secret cache** (`~/.berth/<id>.secrets.json`): a versioned file
  (`"version": 1`) that every 1.x release reads and writes, and the names of
  the secrets in it. A binary refuses a cache from a newer format.

Not covered: the wording and layout of human output (the plain table, the
interactive screens, plan lines, messages — script against the exit status and
`--json`); the exact content of the files berth renders on a host (a release
may change a template, and the next `berth provision` re-renders that file once
— drift being corrected, not a break); berth's Go code (it is a command, not a
library: everything but the `cmd` entry point lives under `internal/`); and
what building from source requires.

`requires_berth` ties a config to this scheme. A config names the oldest
release whose features it uses, so a config that starts using a key added in a
later 1.x raises it to that release (see
[Minimum berth version](#minimum-berth-version-requires_berth)). Upgrading the
binary within a major never needs a config change. Compatibility runs forward
only: an older binary refuses a config that names a newer release, and the
[version floor](#version-floors) stops it on a host a newer berth has changed.

## Package sources

By default every component is installed from Debian 13's own repositories. Where
a newer version is wanted, a per-component `source` selects a trusted upstream
apt repository whose signing-key fingerprint is pinned in berth and scoped with
`signed-by`:

```yaml
php:
  version: "8.5"
  source: sury        # auto | sury | debian   (Debian ships 8.4; Surý provides 8.5)
nginx:
  source: nginx       # debian | nginx         (nginx.org mainline)
database:
  engine: mariadb     # mariadb | postgres
  source: mariadb     # mariadb engine: debian | mariadb (mariadb.org 12.3 LTS)
                      # postgres engine: debian | pgdg   (apt.postgresql.org / PGDG)
```

Each repository's signing key is fetched once, verified against the pinned
fingerprint and stored on the host. Upstreams extend a key's validity under
the same fingerprint, so a provision fetches the key again when the copy on
the host is within 180 days of its expiry (at most once every 7 days, and
only a key matching the pinned fingerprint is accepted). The refresh
replaces the keyring and nothing else; if the upstream cannot be reached, or
has not published an extended key yet, the run continues and warns with the
expiry date. The
same applies to repositories declared under `apt.repos`.

### Composer

Composer is not an apt package: berth downloads the official installer,
verifies it against Composer's published SHA-384 and installs
`/usr/local/bin/composer`. Debian's own `composer` package is frozen at the
release's version and tested against Debian's PHP only, which does not fit a
host running a newer PHP from Surý.

Updates are the host's own job. While `composer.auto_update` is on (the
default), berth manages `/etc/cron.d/berth-composer-update`, which runs
`composer self-update --stable` every day at 04:17 as root. The host therefore
follows Composer's stable channel — a future major release included — without
anyone logging in.

- `berth provision` installs Composer when it is missing and never updates an
  installed one; a new Composer release is not drift.
- The cron only ever runs `/usr/local/bin/composer`. A Composer berth did not
  install (the Debian package in `/usr/bin`, say) is never touched. When that
  is the `composer` on the host's `PATH`, every run — and
  `berth status --drift` — warns that the cron does nothing for it.
- Each run logs to the journal: `journalctl -t berth-composer`.
- To undo an update: `sudo composer self-update --rollback` (one previous
  version is kept). The next nightly run updates again, so also set
  `composer.auto_update: false` and provision if the rollback should hold.
- `composer.auto_update: false` removes berth's cron and leaves the installed
  binary as it is; updating Composer is then yours (`sudo composer self-update`).

### Changing `php.version` on a provisioned host

`php.version` is effectively immutable once sites are provisioned: the
per-site FPM sockets (`/run/php/berth-<pool>.sock`) are shared between PHP
versions, so an old master left running would fight the new one over them.
berth refuses loudly (in both the `accounts` and `php` steps, `--force`
included) while pools of another version remain. To migrate, in a maintenance
window: (0) put every application into maintenance mode (`php artisan down`,
which also pauses its scheduler) and stop berth's Supervisor programs —
installing the new version's CLI package switches the system `php` at once,
so a cron run or a worker started in between would already execute on the
new version; (1) inventory `/etc/php/<old>/fpm/pool.d/*.conf` — berth's pools carry
the exact first line `; managed by berth`; move anything else off that master
first; (2) `systemctl disable --now php<old>-fpm`; (3) remove only the
confirmed berth pool files; (4) re-run a full `berth provision`; (5) verify
only the new `php<ver>-fpm` holds the `/run/php/berth-*.sock` sockets;
(6) start the Supervisor programs again and bring the applications back up
(`php artisan up`).

Each defaults to `debian`. `database.source` accepts `debian` or the chosen
engine's producer repo (`mariadb` for MariaDB, `pgdg` for PostgreSQL). An
upstream source aborts the run if the fetched key does not match the pinned
fingerprint.

### Extra apt repositories & packages

Beyond the built-in upstreams (sury/nginx.org/MariaDB/PGDG), a server config
may declare extra third-party repositories and packages:

```yaml
apt:
  repos:
    - name: signal-cli
      uri: https://packaging.gitlab.io/signal-cli
      suite: signalcli
      components: [main]        # optional, defaults to [main]
      key_url: https://packaging.gitlab.io/signal-cli/gpg.key
      fingerprint: 02BD5FB7BA4650D50ED69002797DFE3F4F80269B
  packages: [signal-cli-native, htop]
```

Semantics:

- `fingerprint` (the full 40-hex signing-key fingerprint) is required — berth
  pins every repository key and refuses a bundle that does not contain
  exactly that key. `uri` and `key_url` must be `https://`.
- Repos are fully declarative: the source list lands at
  `/etc/apt/sources.list.d/berth-<name>.list` with a pinned keyring, and a
  repo REMOVED from the config is swept from the host (list + keyring) on the
  next run. A foreign file in the `berth-*` namespace is never touched.
- Packages are **install-only**: berth installs missing ones (after the
  declared repos are registered) but never uninstalls a package you remove
  from the list — uninstall manually with `apt-get remove`.
- Declare **concrete** package names, not virtual ones: convergence is probed
  with `dpkg -s <name>`, which never reports a virtual package as installed,
  so a virtual name would re-trigger installation on every run and the host
  would never report fully converged.
- Double-check names containing a dot: when no package matches the literal
  name, `apt-get install` falls back to treating it as a POSIX regex, so a
  typo'd dotted name (e.g. `python3.99`) can match — and install —
  unintended packages.
- Switching a built-in source back to stock (e.g. `nginx.source: nginx` →
  `debian`) now also removes the corresponding upstream repo. Installed
  packages KEEP their upstream versions — apt never auto-downgrades. To return
  to the Debian build: check `apt policy <pkg>`, then
  `apt-get install <pkg>=<debian-version>` (or remove and reinstall).

## Performance

berth tunes the host for production Laravel out of the box:

- **OPcache** is configured for production (`opcache.validate_timestamps=0`, with
  sized memory / interned-strings / accelerated-files). FPM SAPI only, so
  long-running CLI workers never serve stale bytecode.
- **Valkey (Redis-compatible), one instance per site** — with `valkey: true`
  every site gets its own Valkey instance running as that site's OS user,
  reachable only through a unix socket in a directory owned by that user
  (no TCP listener at all). Tenant isolation is enforced by the OS, not by
  passwords or key prefixes; `artisan cache:clear` flushes only that site's
  own cache DB. The `tuning.valkey_maxmemory` / `tuning.valkey_maxmemory_policy`
  knobs apply per instance. Valkey is wired as the cache, session and queue
  backend when berth first seeds a site's `shared/.env` (without Valkey the
  app keeps the database driver), so enable `valkey` before the initial
  provision — the `REDIS_*` lines are seed-time-only: flipping `valkey:` on
  an already-seeded host never rewrites the existing `.env`, and the
  `database` step refuses to continue while the site's `REDIS_HOST` /
  `REDIS_PORT` still point elsewhere (the checked keys are listed under
  [Multiple sites](#multiple-sites-isolated-per-domain)); update the site's
  `.env` by hand, or remove it so the next run re-seeds it (cached secrets
  are reused). Flipping `valkey: false` on a provisioned host makes the
  next full run (or `--only valkey`) stop and remove every berth-managed
  instance — **first** move each application's `.env` cache/session/queue off
  the Valkey socket, or the app breaks the moment the instance goes away.
  Instance data under `/var/lib/berth-valkey/` is kept; the package and the
  disabled stock service are left alone. Note `--only <other-step>` runs do
  not perform this cleanup.
- **Dedicated queue instance** — with `valkey_queue: true` (requires
  `valkey: true`) every site gets a *second* Valkey instance for the
  application's job queue, kept apart from the cache/session one so a
  cache under memory pressure can never evict jobs. It runs as the site's
  user from the same unit template with its own values:
  `berth-valkey-<pool>-queue.service`, socket
  `/run/berth-valkey/<pool>/queue.sock` (the same owner-only directory as
  the cache socket), data under `/var/lib/berth-valkey/<pool>-queue/`,
  `maxmemory` from `tuning.valkey_queue_maxmemory` (default `256mb`), a
  fixed `maxmemory-policy noeviction` (a full queue refuses writes instead
  of dropping jobs) and fixed `appendonly yes` / `appendfsync everysec`
  persistence. Because both instances share one runtime directory, both
  units carry `RuntimeDirectoryPreserve=yes` while the knob is on —
  switching it on (or off) therefore re-renders the cache unit once and
  restarts that instance (its RDB snapshot is saved on shutdown). The first
  seed of a site's `shared/.env` adds `REDIS_QUEUE_HOST=<queue socket>` and
  `REDIS_QUEUE_PORT=0` for an application that reads them (with a fallback
  to `REDIS_HOST`/`REDIS_PORT`); on an already-seeded host add the two
  lines by hand — they are seed-time-only and never checked later. The
  per-site backup takes an RDB snapshot of the queue instance (see
  [Backups](#backups-opt-in)). `berth status` lists the queue units after
  the cache ones and `status --drift` pings each queue socket as the site
  user. `valkey_queue: false` stops and removes the queue units like
  orphans (data under `/var/lib/berth-valkey/<pool>-queue/` is kept) —
  remove the `REDIS_QUEUE_*` lines from the `.env` first, or the app keeps
  dialling a socket that no longer exists. A site whose pool name ends in
  `-queue` is refused while the knob is on, since it would share the queue
  instance's unit and data-directory names with another site. Before
  managing any instance berth also checks that an existing data directory
  (`/var/lib/berth-valkey/<pool>` or `<pool>-queue`) belongs to the site's
  user: systemd would otherwise re-own a previous tenant's dataset on the
  next start, so a foreign-owned directory stops the run (not bypassable
  with `--force`) until it is moved, removed or `sites[].user` is pinned
  to its owner.
- **HTTP/3 (QUIC)** is available per site with `http3: true` (requires `ssl` and
  `nginx.source: nginx`); berth also opens UDP/443.
- **gzip** (`nginx.gzip`, default on): berth writes
  `/etc/nginx/conf.d/berth-gzip.conf`, which compresses text responses —
  HTML, JSON, CSS, JS, SVG, XML, plain text — dynamic PHP output included
  (`gzip_vary on`, level 5, 256-byte minimum). The file's shape follows
  `nginx.conf`: berth reads the directives set directly in its `http` block
  and leaves out every one that is already there — `gzip`, `gzip_vary`,
  `gzip_proxied`, `gzip_comp_level`, `gzip_min_length` — because nginx
  rejects a second one in the same context as a duplicate (`gzip_types` is
  additive and always written). Debian's stock `nginx.conf` carries
  `gzip on;`, so there the drop-in adds only the tuning; nginx.org's ships
  the directive commented out, so the drop-in switches it on; tuning an
  operator uncommented stays theirs. Directives inside nested `server` or
  `location` blocks do not count. A `gzip off;` in the `http` block is
  refused outright, with the two ways out. `gzip: false`
  removes the drop-in (a file there that berth did not write is left alone)
  and leaves gzip to the stock `nginx.conf`: Debian's package then still
  compresses `text/html`, nginx.org's compresses nothing. Compressing dynamic
  responses exposes a page that reflects attacker-controlled input next to a
  secret to BREACH; Laravel's CSRF token is per session and unmasked, so an
  application that echoes user input into such a page may prefer
  `gzip: false`.
- nginx serves fingerprinted Vite assets under `/build/assets/` with a one-year
  cache and gzip (whatever `nginx.gzip` says), and raises
  `client_max_body_size` for typical uploads.

### Service tuning (`tuning:`)

berth applies conservative, managed tuning automatically:

- **Valkey** (when `valkey: true`) — every per-site instance is started with
  `maxmemory` and `maxmemory-policy` so its cache evicts instead of returning
  OOM errors once full (Valkey's default is `noeviction` with no `maxmemory`,
  so a full cache fails writes). The limits apply to each instance separately.
  The optional queue instance (`valkey_queue: true`) takes only
  `valkey_queue_maxmemory`; its policy is always `noeviction`.
- **MariaDB** (when `database.engine: mariadb`) — a `mariadb.conf.d` drop-in
  sets `innodb_buffer_pool_size`, and opt-in `mariadb_slow_query_log` logs
  queries slower than `mariadb_long_query_time` seconds (default 2) to
  `/var/log/mysql/mariadb-slow.log`. berth creates `/var/log/mysql` itself
  (Debian 13 logs to the journal and no longer ships it — a missing directory
  would silently disable slow logging for the whole server process); the
  distro logrotate already rotates `/var/log/mysql/*.log`. Four optional
  parity knobs — `mariadb_log_file_size` (innodb redo log),
  `mariadb_tmp_table_size` (sets `tmp_table_size` and `max_heap_table_size`
  together — the in-memory temp-table limit is the minimum of the two),
  `mariadb_max_connections`, and `mariadb_max_allowed_packet` (max 1G —
  MariaDB's hard ceiling) — render into the same drop-in only when set;
  omitted knobs leave the engine's stock defaults in force.
- **PHP-FPM** (always) — a managed FPM-only `conf.d` drop-in sets
  `memory_limit`, upload sizing, `max_execution_time`, `max_input_vars` and
  `expose_php = Off`. The CLI SAPI keeps Debian's stock unlimited values, so
  queue workers and artisan runs are unaffected. `php_upload_max` is the max
  single-file size: `post_max_size` and nginx `client_max_body_size` are
  derived slightly larger (multipart headroom), so a file of exactly that size
  uploads — note all files in one request share the derived total.
  `php_fpm_max_children` raises `pm.max_children` of every site's pool
  (default 10); the remaining `pm` settings stay fixed (`dynamic`, spares
  2/1/4), which is why the knob is floored at 4.

Every value is overridable; omit a field to keep its default:

```yaml
tuning:
  valkey_maxmemory: 256mb              # default
  valkey_maxmemory_policy: allkeys-lru # default; any Valkey eviction policy
  valkey_queue_maxmemory: 256mb        # default; the valkey_queue instance (policy fixed to noeviction)
  mariadb_innodb_buffer_pool: 256M     # default
  mariadb_slow_query_log: false        # default; opt-in slow query log
  mariadb_long_query_time: 2           # default; seconds, needs the slow log on
  mariadb_log_file_size: 1G            # 4M-512G; omit = engine default (96M)
  mariadb_tmp_table_size: 128M         # omit = engine default (16M)
  mariadb_max_connections: 256         # omit = engine default (151); 10-100000
  mariadb_max_allowed_packet: 64M      # omit = engine default (16M); max 1G
  php_memory_limit: 256M               # default
  php_upload_max: 32M                  # default; max single-file upload; body caps derived
  php_max_execution_time: 30           # default; seconds, 1-300
  php_max_input_vars: 1000             # default; 1-1000000
  php_fpm_max_children: 16             # default 10; 4-10000
```

Each site's Valkey instance serves its cache, session and queue together, so
`allkeys-lru` can evict queued jobs under memory pressure; use `volatile-lru`
to evict only keys that carry a TTL, or `valkey_queue: true` to move the
queue onto its own non-evicting, AOF-persisted instance.

`php_max_execution_time` is capped at 300 s — berth's opinionated bound; work
that runs longer belongs in queue workers, not web requests.

### Deploy hook (required with OPcache)

Because `opcache.validate_timestamps=0`, new code is served only after PHP-FPM is
reloaded. berth does not deploy code, so after your deployer swaps the release
symlink it must reload FPM (and restart any running queue worker):

```php
// deploy.php (Deployer) — berth grants the site user exactly this reload, nothing more.
// The command is version-stable: the PHP version lives inside the berth-managed
// wrapper, so a future php version migration never touches your deploy pipeline.
// Note: it reloads the shared per-version FPM master, gracefully recycling every
// site's pool on the host (FPM has no per-pool reload).
after('deploy:publish', function () {
    run('sudo /bin/sh /usr/local/sbin/berth-reload-fpm'); // clear OPcache -> serve new bytecode
});
// plus: php artisan queue:restart  (or horizon:terminate) so a running worker picks up the new code
```

## Security & hardening

Every provision hardens the host (in addition to the anti-lockout SSH drop-in,
which disables root login, password and keyboard-interactive authentication
only after verifying the `berth` admin account can connect with a key and
sudo — and berth verifies via `sshd -T` that these global directives win in
the configuration sshd loads, so an image drop-in such as cloud-init's cannot
silently re-enable password logins; operator-added `Match` blocks are out of
scope):

- **Automatic security updates** — the APT periodic config is written so
  `unattended-upgrades` actually applies updates (the package alone is inert
  without it), and berth extends its allowed origins to the upstream
  repositories the config uses — Surý (PHP other than 8.4, or
  `php.source: sury`), nginx.org (`nginx.source: nginx`), MariaDB
  (`database.source: mariadb`) and PGDG (`database.source: pgdg`) — through
  the managed `/etc/apt/apt.conf.d/52berth-unattended-upgrades`. Upstream
  repositories do not separate security fixes from other updates, so all
  updates from them are applied, not only security fixes — patch releases of
  the pinned PHP branch, MariaDB series and PostgreSQL major, and, for
  nginx.org (the mainline repository), new mainline releases too — except as
  noted below. Updates, and the service restarts their packages trigger,
  happen in the host's APT periodic runs (on stock Debian
  `apt-daily-upgrade.timer`: around 06:00 with up to an hour's randomized
  delay, caught up after downtime); berth does not set the window. Details:
  - **Metapackages are blacklisted.** Surý and PGDG packages named
    `php`/`php-*` (plus `libapache2-mod-php` and `libphp-embed`) or
    `postgresql`/`postgresql-*` whose names carry no version (`php`,
    `php-fpm`, `php-bz2`, `postgresql`, `postgresql-client`, …) follow the
    repository's DEFAULT major; upgrading one would install a second PHP
    branch or PostgreSQL cluster beside the running one, so
    unattended-upgrades never upgrades them. Versioned packages (`php8.5-*`,
    `postgresql-18`) and `*-common` are updated. This stops the
    default-tracking metapackages only — a new major could still arrive if
    another installed package's new version hard-depended on it (none did in
    these repositories' indexes as of the 2026-09-30 audit).
  - **Side effect:** the blacklist works by package NAME, regardless of the
    repository, so while Surý or PGDG is in use a few non-metapackages
    sharing the pattern (`php-pear`, `php-phalcon`, `postgresql-filedump`) —
    and their Debian namesakes — stay on manual `apt-get upgrade`, as does
    any upgrade that needs a newer blacklisted package.
  - berth itself never upgrades the installed `postgresql` metapackage
    either (`apt-get install --no-upgrade`); moving to a new PostgreSQL major
    is a deliberate, manual migration. Switching `database.source` from
    `debian` to `pgdg` on a host that already runs Debian's PostgreSQL
    therefore keeps the installed metapackage in that run; the versioned
    `postgresql-NN` package moves to the PGDG build through the next
    unattended upgrade (or `apt-get upgrade`). A manual `apt upgrade` or
    `apt full-upgrade` is NOT constrained by the blacklist: there — and on
    any PGDG host once PGDG moves its default major — it upgrades the
    metapackage and installs the new major beside the running cluster. Use
    `apt-get upgrade`, which keeps such an upgrade back, or
    `apt-mark hold postgresql`. Hold the metapackage rather than removing
    it: the database step's Check is unsatisfied whenever the `postgresql`
    metapackage is missing, so the next provision that runs the database
    step always reinstalls it — and if PGDG's default major has moved, that
    installs the new major and a second cluster beside the running one.
  - Patterns match repository METADATA (Origin, codename, host), not
    ownership: a repository you add under `apt.repos` from the same host with
    the same Origin and codename is matched too. berth adds no pattern for
    `apt.repos` repositories (a stock Debian pattern or one you add yourself
    can still match them).
  - With `nginx.source: nginx`, berth edits nginx.org's stock
    `/etc/nginx/nginx.conf` (the worker user). If nginx.org ships a changed
    stock file, dpkg would ask about it: with Debian's default
    unattended-upgrades settings nginx is then held back until a manual
    `apt-get upgrade`, which asks about the file interactively; if you
    configured `--force-confnew` the package's file replaces berth's edit,
    and the reverted worker user breaks every site
    (workers running as `nginx` cannot reach the site trees or the FPM
    sockets) until the next provision re-applies the edit; `--force-confold`
    keeps berth's edit.
  - After upgrading berth to a version that changes this drop-in, or after
    changing a php/nginx/database source, run a full provision or
    `--only base` first: `--only` of any step that requires `base` (php,
    nginx, database, site, tls, …) refuses with `base` among the unmet
    prerequisites while `base` is unsatisfied.
  - **`apt.upstream_updates: manual`** keeps the upstream repositories out
    of unattended-upgrades: berth removes its `52berth-unattended-upgrades`
    drop-in, metapackage blacklist included (a file there that berth did not
    write is left alone, even with `--force`), so unattended-upgrades no
    longer installs updates from Surý, nginx.org, MariaDB or PGDG. The
    repositories stay configured, and updates from Debian's own repositories
    (the stock unattended-upgrades origins) are still applied automatically —
    including to a package Debian also ships (PHP 8.4 from Surý, PostgreSQL
    17 from PGDG) once Debian publishes a newer version than the installed
    one, which then replaces it with Debian's build. You choose when the
    upstream packages move — see
    [Controlled upstream update](#controlled-upstream-update). Provisioning
    still installs missing upstream packages but never upgrades installed
    ones (`apt-get install --no-upgrade` in the php, nginx and database
    steps), though a newly installed package can still pull in newer
    versions of the packages it depends on. For example, Surý's
    `php<ver>-*` packages require the exact version of `php<ver>-common`, so
    adding a missing PHP extension can upgrade `php<ver>-common` and with it
    every installed `php<ver>-*` package. Two installs do not pass
    `--no-upgrade` at all: the extra packages under `apt.packages` and the
    database dump client the `backups` step installs when its binary is
    missing (`mariadb-client` or `postgresql-client`) use a plain
    `apt-get install`, which can likewise upgrade upstream packages they
    depend on. The default is `auto` (leaving the key out is the same).
- **fail2ban** — a managed jail bans SSH brute-forcers (bound to your configured
  SSH port) and repeat offenders (`recidive`). berth writes it as
  `/etc/fail2ban/jail.d/99-berth.conf`, leaving `jail.local` — which loads
  after `jail.d/` and keeps final say — free for your own overrides. Tunable,
  with safe defaults:

  ```yaml
  fail2ban:
    bantime: 1h       # ban duration
    findtime: 10m     # window failures are counted in
    maxretry: 5       # failures before a ban
  ```

- **TLS** — HTTPS sites with a real (Let's Encrypt) certificate send HSTS
  (`max-age` one year) and use a modern TLS profile (TLS 1.2/1.3, strong ciphers,
  session tickets off); self-signed sites deliberately omit HSTS.
- **Post-quantum key exchange** — both encrypted channels prefer a hybrid key
  exchange (classical + ML-KEM); a session that negotiates it is protected
  against later decryption of recorded traffic by a quantum computer:
  - berth's own SSH connections negotiate `mlkem768x25519-sha256` with
    Debian 13's OpenSSH, since both ends prefer it (a server configured to
    offer only classical algorithms gets a classical exchange);
  - HTTPS vhosts set no `ssl_ecdh_curve`, so nginx uses OpenSSL's default
    TLS 1.3 groups, which lead with `X25519MLKEM768` from OpenSSL 3.5 on.
    The `nginx` step requires the installed nginx to load OpenSSL 3.5 or
    newer (Debian 13 ships it and both nginx sources link it) and refuses one
    that does not; `--force` does not bypass that. Clients without
    post-quantum support fall back to a classical group. An `ssl_ecdh_curve`
    you set yourself at `http` level (in `nginx.conf` or `conf.d/`) applies to
    berth's vhosts too — keep `X25519MLKEM768` first in it.

  Authentication keys stay classical on purpose: the ed25519 deploy and
  offsite keys, the hosts' SSH keys and the TLS certificates. Breaking them
  later does not expose recorded traffic — an attacker would need to do it
  during the session — and post-quantum (ML-DSA) SSH keys and certificates
  are not yet widely accepted by OpenSSH, Git hosts and browsers.
- **Log rotation** — per-site PHP-FPM and Supervisor program (queue worker +
  daemon) logs are rotated so they never fill the disk.
- **Firewall** — `ufw` allows only SSH and 80/443 (plus UDP/443 with HTTP/3);
  extra inbound rules, and switching ufw off, are declared in the `firewall:`
  block — see [Firewall rules](#firewall-rules-firewall).
- **Break-glass console access** (`system.break_glass`, opt-in) — every berth
  account is created with a locked password, which makes the provider's
  console/VNC useless when SSH is down (only rescue mode remains). Setting
  `break_glass: true` gives the `berth` account a generated password, stored
  locally in `~/.berth/<name>.secrets.json` (0600) so you can type
  it at the console. It never opens a network path — sshd keeps
  `PasswordAuthentication no` — but note the `berth` account has full sudo, so
  treat the cached password as a root credential. Setting the knob back to
  `false` locks the password berth set on the next provision (ownership is
  tracked via the cache entry, and locking removes the cached plaintext); a
  password berth did not set is left alone, and an existing usable password
  is reused, never rotated.

### Controlled upstream update

With `apt.upstream_updates: manual`, upgrade the upstream packages yourself, in
a maintenance window you choose:

1. Stop every berth Supervisor program on the host — per site, the queue worker
   `berth-<pool>` and each daemon `berth-<pool>-<name>`, where `<pool>` is the
   site's domain with dots replaced by underscores:

   ```sh
   sudo supervisorctl stop 'berth-<pool>:*'          # the queue worker
   sudo supervisorctl stop 'berth-<pool>-<name>:*'   # each daemon
   ```

2. Upgrade:

   ```sh
   sudo apt-get update && sudo apt-get upgrade
   ```

   Use `apt-get upgrade`, not `apt upgrade` or `apt full-upgrade`: those two
   can install a new PHP or PostgreSQL major beside the running one (the
   PostgreSQL note under "Automatic security updates" in
   [Security & hardening](#security--hardening) explains why). A package
   `apt-get upgrade` keeps back needs a new dependency; upgrade it by name only
   after checking what it pulls in.

   With `nginx.source: nginx`, an nginx.org update can ask what to do about
   the modified `/etc/nginx/nginx.conf`. Keep the currently-installed version
   (`N`, the default): berth edits that file's `user` line, and the package
   maintainer's version would undo the edit.

3. Check both configurations; each must report that it is OK:

   ```sh
   sudo nginx -t
   sudo php-fpm<ver> -t      # e.g. php-fpm8.5 -t
   ```

4. Start the programs again:

   ```sh
   sudo supervisorctl start 'berth-<pool>:*'
   sudo supervisorctl start 'berth-<pool>-<name>:*'
   ```

   or, with `workers: running`, run `berth provision`, which starts them.

5. Run `berth provision` (see [After a package upgrade](#after-a-package-upgrade)).

### After a package upgrade

A package upgrade — yours with `apt-get upgrade`, or the nightly
unattended-upgrades run — restarts the service whose own package changed and
nothing else. Everything that only *uses* an upgraded library (an OpenSSL or
libc update, for one) keeps running the old copy until it is restarted, and
berth's per-site Valkey instances keep the old `valkey-server` binary. So:

**After packages were upgraded, run `berth provision`.** `provision --dry-run`
and `berth status --drift` show whether it has anything to do.

The last step of a provision, `restarts`, finds the services that still run a
library or binary which was replaced on disk and restarts the ones berth
manages: the database server, the per-site Valkey instances, PHP-FPM, nginx,
Supervisor, cron and fail2ban, in that order.

- nginx and PHP-FPM are restarted only after `nginx -t` and `php-fpm<ver> -t`
  pass; a failing check stops the step before anything is restarted.
- A database or Valkey restart drops every connection, so pick the moment.
  Before restarting either, the step stops the Supervisor programs that are
  running, so a worker finishes its current job instead of losing its
  connection halfway; it then waits until the database accepts connections
  and the Valkey sockets exist, and only then starts the same programs again
  (including ones that do not autostart) and waits until each is running.
- Workers get five minutes to finish. A program still busy after that is
  named in a warning and the restarts go ahead; its job may fail on the lost
  connection. The programs come back as soon as the database and Valkey are
  ready, before the remaining restarts. One that is still stopping at that
  point does not hold the others down: they are started, the run finishes
  its restarts, and then fails naming that program with the
  `supervisorctl start` command to run once it has stopped.
- The scheduler cron and HTTP requests are not held back: a `schedule:run` or
  a request that lands in the seconds of a restart fails. Put the application
  into maintenance mode first if that matters.
- sshd and system services (journald, dbus, …) are never restarted by berth,
  and neither is a Supervisor or Valkey the config does not make berth run.
  Every run names the ones still on a replaced library in a warning that ends
  with the `sudo systemctl restart …` command for them, ready to paste.
- dbus and the network managers (systemd-networkd, NetworkManager, …) are the
  exception: restarting them on a live host can break systemd's own services
  or cut your connection, so they are never part of that command. They get a
  warning of their own and pick up the new library at the next reboot.
- berth never reboots the host. While a reboot is pending (a new kernel only
  takes effect after one) every run says so in a warning.

### Firewall rules (`firewall:`)

Every provision enables `ufw` with the built-in rules — your SSH port, `80,443/tcp`
and, with an HTTP/3 site, `443/udp`. The `firewall:` block adds inbound rules
berth owns, or switches ufw off altogether:

```yaml
firewall:
  enabled: true              # default; false = berth keeps ufw disabled (see below)
  allow:
    - name: zabbix           # ^[a-z0-9-]{1,32}$, unique — the ufw comment becomes berth:zabbix
      port: 10050            # one port, 1-65535
      proto: tcp             # tcp (default) | udp
      from: 203.0.113.10     # optional source address or CIDR; omitted = any source
```

Semantics:

- Rules are fully declarative. Each entry is added as ONE ufw rule carrying the
  comment `berth:<name>`, spelled the way `ufw show added` prints it back:
  `ufw allow 10050/tcp comment 'berth:zabbix'` without `from`, or
  `ufw allow from 203.0.113.10 to any port 10050 proto tcp comment 'berth:zabbix'`
  with it. An entry removed from the config is deleted from the host on the next
  run (`ufw delete` of exactly that line, comment included); changing an entry's
  port, protocol or source deletes the old rule and adds the new one. Rules are
  added after the built-in ones and before `ufw --force enable`, so a fresh
  provision never closes the firewall on itself. `--dry-run` lists the exact
  ufw commands the run would issue.
- Ownership is the comment, on the two rule shapes above. A rule whose comment
  does not start with `berth:` — one you added by hand, or berth's own built-in
  rules, which carry no comment — is never selected for deletion; the one way
  berth changes such a rule is the adoption described below. A `berth:` comment on any
  other kind of rule (an application profile, a `route` rule, an interface
  rule) stops the step until you delete or re-comment that rule yourself: ufw
  deletes such rules by different keys, so berth refuses to guess.
- The built-in rules may not be repeated under `allow` (an entry equal to the
  SSH rule, or to `443/udp` while an HTTP/3 site exists, is refused: ufw keeps
  one rule per port/protocol/source, and deleting such an entry later would take
  the built-in rule with it). Two entries describing one port/protocol/source
  under different names are refused for the same reason.
- ufw keeps one rule per port, protocol and source. A rule already on the host
  for that tuple — whatever its comment or action — is replaced by berth's rule
  when the entry is added (ufw reports `Rule updated`), and from then on it is
  berth's, removal included. `--dry-run` marks the entry as adopting the
  existing rule when that rule is an `allow` for the same port, protocol and
  source; a `deny`, `reject` or `limit` rule for that tuple is replaced all the
  same but shows up as a plain add. The same replacement happens the other way round when a
  leftover berth rule coincides with a built-in one (say you removed an own
  `443/udp` entry while turning HTTP/3 on): the built-in `ufw allow` takes it
  over, and the plan says so instead of promising a delete.
- Spell `from` the way ufw prints it: a bare address for a single host (no
  `/32` or `/128`), lowercase compressed IPv6, a network address with its host
  bits zero (`203.0.113.0/24`, not `203.0.113.5/24`), no `/0` (omit `from`
  instead) and no IPv4-compatible or IPv4-mapped IPv6 (`::a.b.c.d`,
  `::ffff:a.b.c.d` — use the IPv4 address). Validation names the canonical
  spelling; any other one would read as drift on every run, because berth
  compares the exact text ufw prints.
- A rule half-written by ufw (its IPv6 write failed while ufw still reported success — a transient I/O error on the host) or half-removed by hand is not detected: berth reconciles on `ufw show added`, which lists one line per rule for both families. Remedy: `ufw status numbered` → `ufw delete <n>` for the remaining family, then provision again.
  A `ufw status` that fails or prints something berth does not recognize stops
  the step instead of guessing.
- `berth status --drift` reports a missing, extra or changed berth rule (and,
  with `enabled: false`, an active ufw) as drift of the `hardening` step;
  `berth provision --only hardening` is enough to apply a rule change.
- **`enabled: false` keeps ufw disabled.** berth does not add rules or enable
  ufw, and if ufw is installed and active it runs `ufw --force disable`. This
  lowers the host's protection — every service bound to a public address is
  reachable — so treat it as a deliberate choice (for example a provider
  firewall in front of the host). fail2ban and the sshd hardening stay in
  place either way. The ufw package is neither installed nor removed in this
  mode (install-only, like `apt.packages`), and `allow` must be empty while
  the firewall is off.
- `berth init` does not ask about this block; write it by hand.

### Cloudflare origin lockdown (`cloudflare_only:`)

When a site sits behind Cloudflare's proxy, direct hits to the origin IP bypass
the edge entirely. Set `cloudflare_only: true` to lock the origin down to
Cloudflare's network. It is **opt-in** (default `false`), server-wide with a
per-site override:

```yaml
cloudflare_only: true          # server-wide default
sites:
  - domain: app.example.com
    deploy_path: /var/www/app
    ssl: true
    ssl_mode: selfsigned       # see the cert note below
    cloudflare_only: false     # per-site override of the server default
```

Enforcement is at the nginx layer: requests whose source IP is not in
Cloudflare's published edge ranges are dropped with a bare `444` (connection
closed, no response). berth also restores the real visitor IP from the
`CF-Connecting-IP` header (via `set_real_ip_from` / `real_ip_header`), so access
logs and fail2ban see the actual client rather than Cloudflare's edge.

**Certificate guidance:** pair a *proxied* `cloudflare_only` site with
`ssl_mode: selfsigned`. With the A record pointing at Cloudflare, the origin is
not publicly reachable on its own name, so a public CA cannot validate the
domain against the origin; berth rejects the pairing at validation. Use a
[Cloudflare Origin
Certificate](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/)
(or any self-signed cert) on the origin and set the Cloudflare SSL/TLS mode to
**Full** so the edge encrypts to the origin without validating its certificate
against a public CA.

`cloudflare_only` requires `ssl_mode: selfsigned` (or `ssl: false`) —
validation rejects Let's Encrypt because a proxied DNS record never points at
the origin.

### Version floors

berth records on each host the newest berth version — release or source
build — that has changed it, in `/var/lib/berth/version-floor` (root-owned,
with a line such as `VERSION=v1.0.0`), so an older binary cannot quietly undo
what a newer one set up. The `preflight` step reads and writes it:

- Every real run raises the floor to the running binary's version before it
  changes anything else on the host — under `--only` and `--skip-ssl` too, and
  even when the run later fails or is interrupted. A run by the same version
  leaves the file as it is. Upgrading to a newer release is never blocked.
- A binary built from source past a tag (`make build`, version
  `v1.0.0-3-gabc1234`) records that full version and counts as newer than the
  `v1.0.0` release. Moving such a host to the release binary is a rollback and
  needs `--allow-downgrade`; a source build stamped with
  `make build VERSION=v1.0.0` records `v1.0.0` instead.
- A binary older than the floor stops in `preflight`, before any change on the
  host: `host was last changed by berth vX.Y.Z, this binary is … — use vX.Y.Z
  or newer`. `--dry-run` and `berth status --drift` report the same stop (they
  never write the floor). An unreadable or malformed floor file stops the run
  the same way.
- `--allow-downgrade` is the deliberate rollback: the run goes ahead and
  lowers the floor to the running binary's version (or rewrites an unreadable
  file). `--force` does not replace it — it authorizes overwriting files berth
  does not manage, never running an older berth over a newer one.
- Under `--only`, an older binary can first get a read-only refusal from the
  prerequisite gate (`unmet prerequisites: …`) or from a prerequisite's check,
  which run before the pipeline starts; nothing on the host changes either way.
  A full run or `--dry-run` shows the version stop first.
- A development build (`go build`, version `dev`) neither reads nor writes the
  floor; a real run warns that it was skipped.
- berth v0.36.0 and older do not know the file and leave it alone (they also
  reject a config that sets `requires_berth`, see
  [Minimum berth version](#minimum-berth-version-requires_berth)).

### One berth session per host

Only one berth session works on a host at a time. `berth provision` — in every
form: `--dry-run`, `--only`, `--force`, `--skip-ssl`, `--allow-downgrade` — and
`berth status --drift` take an exclusive lock on the host right after
connecting, before the first step, and hold it until they finish. A second
session, from any workstation or terminal, stops at once, before its first step
and before it changes anything, and says who holds the host:

```text
error: host is busy: another berth session holds /var/lib/berth/session.lock — berth v1.0.0 provision by ops@ws (pid 4711) since 2026-11-02T09:32:00Z; wait for it to finish
```

The holder line names the berth version, the command (`provision`,
`provision --dry-run`, `provision --only <step>`,
`provision --dry-run --only <step>`, `status --drift`), the workstation's
`user@host`, its process id and the start time in UTC. If the lock file holds
no line — in the instant after a session took the lock and before it wrote its
line, or just as the holding session ends and clears it — or the line could
not be read, the message ends at the path
(`… holds /var/lib/berth/session.lock; wait for it to finish`). berth does not
queue: wait for the other session to finish and run again. If the lock cannot
be taken for another reason (sudo refused, a broken connection), the run stops
with an error naming the host session lock; it never goes ahead unlocked.

Plain `berth status` (without `--drift`) and `berth site key` take no lock: they
read a few facts without running the pipeline's checks, so you can look at a
host while a provision runs.

In `berth status --drift` (and the interactive view's `d` deep scan) a busy host
is an incomplete scan, not a failed sweep: its drift column reads `scan did not
run`, a `! drift: host is busy: …` line appears under it, every other probe —
certificates, backups, services, disk — is still reported, and the exit code
says the host could not be fully probed. Several configs of one host are
scanned one after another, so a sweep never finds itself busy on configs it
groups together (waiting for its turn does not count against `--timeout`),
while different hosts still run in parallel (`--parallel`). Configs are
grouped by their `host` value (ignoring letter case) and `ssh.port`: two
configs that reach the same box through an IP address and a hostname are not
grouped, their scans can run side by side, and then the one that comes second
reports the host busy.

The lock frees itself and never needs cleaning up on the host:

- when the session ends — normally, with an error, or on ctrl+c. berth waits
  up to 5 seconds for the host to drop it, so a run started right afterwards
  from the same terminal does not find the host busy;
- when berth crashes or is killed, or its connection is closed: the host sees
  the session's channel close;
- after 90 seconds of silence: berth sends a heartbeat every 20 seconds, and the
  host drops a lock that has heard none for 90 seconds (a suspended berth, a
  network that died without closing the connection).

There is no flag to break the lock, and none is needed: a held lock means a
berth session is really running, or went silent less than 90 seconds ago.
`--force`, `--only`, `--allow-downgrade` and `--skip-ssl` never bypass it.

If the lock ends while a run is still going — berth was suspended or the
network stalled past the 90-second lease, or the holding process was killed on
the host — another session may already have the host. berth then stops with
`lost the host session lock /var/lib/berth/session.lock (the lease expired or
the holding process ended); stopped before any further host change`. From the
moment it notices, it sends no further command to the host, and a command
already in flight is terminated (sent TERM, as on ctrl+c). What reached the
host before berth noticed — for example while its process was suspended — has
happened; run `berth provision` again once the host is free. Stopping berth
yourself — ctrl+c, SIGTERM, or the per-host `--timeout` of `berth status` — is
never reported as a lost lock, even when it closes the connection and the lock
with it. A drift scan that loses the lock discards its drift result and
reports the scan as not run, with the lost-lock message; the other probes it
made under the lock are still reported.

The lock is a `flock(2)` lock on `/var/lib/berth/session.lock`, owned
`root:root` with mode `0600`. The mode is part of the security model, not
cosmetics: `flock` needs only a file opened for reading, so a file a site user
could open would let that tenant hold the lock indefinitely and keep berth off
the host. The file holds one line of free text naming the session that holds
the lock, and is never parsed. A session clears its line when it releases the
lock, so between sessions the file is empty; only a holding process killed
with SIGKILL (or a host that went down mid-session) leaves its line behind,
until the next session writes its own. Do not delete the file: the lock is
tied to that very file, so a session started after it was removed would not
see one still holding the old file. Leaving it in place costs nothing.

- **A real `berth provision` creates it.** Every run without `--dry-run`
  creates `/var/lib/berth` and the lock file when missing (and resets the file
  to `root:root 0600`) right after connecting, before the first step. A host
  refused later in that run (a local `identity` error about the secret cache,
  a system that is not Debian 13, a version floor newer than the binary)
  therefore keeps `/var/lib/berth` and a root-only lock file, left empty: the
  run clears its holder line when it releases the lock. The file is session
  bookkeeping, not configuration or service state.
- **`--dry-run` and `status --drift` never create anything.** On a host without
  the lock file — a fresh one, or one provisioned only by berth v0.36.0 or
  older — they run without a lock: there is no berth state yet to protect.
  Where the file exists they take the same lock and write their own holder line
  into it (clearing it again when they finish), so a provision they stop can
  say who holds the host. Besides the log and journal lines described under
  [Checking a fleet](#checking-a-fleet), writing and clearing that line is the
  only change they make on the host.
- **berth v0.36.0 and older do not know the lock**: they neither take it nor
  stop for it. They also reject any config that declares `requires_berth`,
  which every config for a newer berth must (see
  [Minimum berth version](#minimum-berth-version-requires_berth)).

## Scheduler, queue workers & daemons

berth installs Laravel's scheduler as a per-site cron running `php artisan
schedule:run` every minute as the site's own user. It is **on by default**; set
`scheduler: false` server-wide, or `scheduler: false` on an individual site, to
skip it (disabling it on a re-run removes the cron).

With `queue: true` berth installs a Supervisor `queue:work` program per site
(dormant by default, see [Running programs](#running-programs-workers)). Tune
that worker — or replace it with **Horizon** — and add arbitrary
long-running processes, per site:

```yaml
queue: true                  # server-wide default: a queue:work worker on every site
sites:
  - domain: app.example.com
    deploy_path: /var/www/app
    queue:                   # tune this site's worker (omit to keep the default above)
      processes: 4           # numprocs
      connection: redis
      queue: default,emails
      tries: 3
      timeout: 90
      max_memory: 256        # MB
    # queue: horizon         # …or run Laravel Horizon instead of queue:work
    # queue: none            # …or opt just this site out of the server-wide worker
    daemons:                 # arbitrary long-running programs (full command)
      - { name: reverb, command: php artisan reverb:start }
```

A daemon's `command` runs in `<deploy_path>/current`, but supervisord looks up
its first word **before** it changes into that directory. A bare name (`php`,
`bash`) is found in `PATH` and an absolute path works as is. A relative path
such as `scripts/run.sh` is never found, so validation rejects it: write
`bash scripts/run.sh` (the interpreter resolves the script after the
directory change) or use an absolute path. The first word is read the way
supervisord splits the line, quotes removed: `"/usr/bin/php" artisan …` is
absolute, `'scripts/run.sh'` is still relative.

By default every program is installed **dormant** (`autostart=false`) — your
deployer starts and restarts them; berth never runs them. `queue: horizon` emits
an `artisan horizon` program instead of `queue:work` (Horizon runs
single-process and manages its own workers, so the `queue:work` knobs don't
apply; configure it in your app's `config/horizon.php`, and note it needs the
Redis/Valkey queue driver).
`queue: none` opts a single site out of the server-wide worker — the only
per-site off switch under `queue: true` (a shorthand like `horizon`; combining
it with the other worker knobs is rejected). Each site
user gets **narrow sudoers** to control only its own programs, and Supervisor is
installed whenever any site declares a worker or a daemon.

### Running programs (`workers:`)

`workers:` decides who starts a site's Supervisor programs — the queue worker
and every daemon. Set it server-wide, or per site (the site value wins, like
`scheduler`):

```yaml
workers: dormant             # server-wide default: dormant | running
sites:
  - domain: app.example.com
    deploy_path: /var/www/app
    workers: running         # per-site override of the server default
```

- **`dormant`** (the default, also when the key is absent): the programs are
  installed with `autostart=false`. berth never starts them, and none starts by
  itself after a reboot; your deployer starts and restarts them.
- **`running`**: the programs are installed with `autostart=true`. A
  provisioning run starts every program that is not RUNNING, and from then on
  Supervisor starts them by itself after a server (or supervisord) restart,
  without a provisioning run. The target is declarative: a later run that
  finds a program stopped reports it as drift and starts it again. A program
  that does not reach RUNNING fails the run. The error quotes supervisorctl's
  status line with its reason (for example `Exited too quickly` or `can't find
  command`) and names both logs: `/var/log/supervisor/<program>.log` (the
  program's output) and `/var/log/supervisor/supervisord.log`, where spawn
  errors land while the program log stays empty. Your deployer keeps its narrow
  `restart` grant, so restart the programs after each deploy to load the new
  release.
- **Boot order:** at boot systemd starts Supervisor, the database and each
  site's Valkey in parallel, and a worker that exits within a second while its
  backend is still coming up (a long InnoDB recovery after an unclean shutdown,
  say) uses up Supervisor's start retries and stays FATAL. So while any site
  runs `running`, berth writes the drop-in
  `/etc/systemd/system/supervisor.service.d/berth-after.conf`, which orders
  `supervisor.service` `After=` the database unit (`mariadb.service` or
  `postgresql.service`) and every `berth-valkey-<pool>.service`, then runs
  `systemctl daemon-reload`. It only orders the start: it adds no
  `Wants=`/`Requires=`, so a database that fails to start does not keep
  Supervisor down. When no site runs `running` any more, berth removes its
  drop-in; a file at that path that berth did not write is left alone. The
  drop-in is managed only while some site still has a queue worker or a
  daemon (otherwise the `supervisor` step does not run), so removing the last
  program leaves it in place; it only orders the start, so it is harmless and
  can be deleted by hand.
- **No release yet:** until `<deploy_path>/current` exists there is no code to
  run, so with `running` the programs stay dormant and the run warns
  (`workers: running is set, but <deploy_path>/current does not exist yet`).
  Provision again after the first deploy to start them.
- **Rewriting a dormant program's conf stops it.** `supervisorctl update`
  removes and re-adds a program whose conf changed; with `autostart=false` the
  re-added program stays STOPPED. When a run is about to change the conf of a
  dormant program that is running — after switching from `running` back to
  `dormant`, or after a berth upgrade that changes the conf — it warns
  (`supervisorctl update leaves <program> STOPPED`). Start the program again
  with your deployer.

**Cutover pattern:** while a new server is not live yet, keep its background
work off (`scheduler: false`, `workers: dormant`). To go live, flip both
together — `scheduler: true` and `workers: running` — and run one provisioning:
the scheduler cron and the programs start in the same run.

## Backups (opt-in)

```yaml
backups:
  enabled: true          # server-wide default (off unless set)
  retention_days: 7      # prune dumps older than N days (default 7)
  schedule: "30 3 * * *" # 5-field cron, run as root (default 03:30 daily)
sites:
  - domain: staging.example.com
    backups: false       # per-site override; nil/absent = inherit server default
```

When enabled, each site gets a managed root cron + `/usr/local/sbin/berth-backup-<pool>`
that writes, into `/var/backups/berth/<pool>/` (**`root:root`, mode 0700**):

- `<db>-<UTC-timestamp>.sql.gz` — passwordless engine dump (MariaDB socket-root / Postgres peer)
- `<pool>-files-<UTC-timestamp>.tar.gz` — a tar of the site's `shared/` (`.env` + `storage/`)
- `<pool>-queue-<UTC-timestamp>.rdb` — with `valkey_queue: true`, a
  point-in-time RDB snapshot of the site's queue instance, taken through
  `valkey-cli --rdb` over the queue socket (the replication protocol — never
  a copy of the live AOF files), written before the sidecar so a failed
  snapshot leaves no sidecar for that timestamp. With the server's default
  diskless replication the snapshot waits ~5 s for the SYNC to start; the
  transfer is bounded to 5 minutes (`timeout -k 10 300`, well inside the
  15-minute wait the offsite script allows for the shared lock), so a wedged
  instance fails that run with a logged reason instead of holding the
  per-site and box-wide backup locks forever.
- `<pool>-meta-<UTC-timestamp>.manifest` — a per-pair sidecar written by the
  same run as its archives, recording the berth version, engine,
  database/user names, site user and `deploy_path` **as of that run** (plus
  `VALKEY_QUEUE_DATA`, the queue instance's data directory, when one exists).
- `manifest` — written by `berth provision` itself (not the cron): the same
  facts for the site's **current** configuration, so a copy of the directory
  stays self-describing. Archives created before a config change may predate
  what it records — match dump/tar pairs by their UTC timestamp and trust
  the pair's own sidecar over the directory manifest.

Old archives (and their sidecars) are pruned by age; the prune matches only
berth's own artifact names, so an operator-parked file in the directory is
never deleted. Disabling backups (per site, or removing the site)
deletes the cron + script + manifest but **never** the existing archive files.

Backups are deliberately **root-owned** (directory and files): the dump cron runs as root,
and a root process must not create files in a directory a tenant can write to (a symlink
pre-planted at a predictable path would be a local-root privesc). Root ownership also means
a compromised *site* cannot read, tamper with, or delete its own backups. Restore is a root
operation (below).

**Restore** (run on the host as root):

```bash
# MariaDB
gunzip -c /var/backups/berth/<pool>/<db>-<ts>.sql.gz | mariadb <db>
# PostgreSQL (plain-SQL dump — psql, not pg_restore)
gunzip -c /var/backups/berth/<pool>/<db>-<ts>.sql.gz | sudo -u postgres psql <db>
# Files
tar -xzf /var/backups/berth/<pool>/<pool>-files-<ts>.tar.gz -C <deploy_path>
```

The PostgreSQL dump carries ownership (`ALTER ... OWNER TO <approle>`), so the app
role and database must already exist before you restore for ownership to be
reestablished. For disaster recovery, re-run berth (it recreates the role/database)
before restoring.

**Full-restore order (disaster recovery — host AND workstation lost):**

0. Recover the backup artifacts from offsite (skip if `/var/backups/berth`
   survived): on any machine with restic, export `RESTIC_REPOSITORY`,
   `RESTIC_PASSWORD` (and `AWS_*` for s3) from your local
   `~/.berth/<id>.secrets.json` and the config, then
   `restic restore latest --target /` — snapshots store absolute paths,
   recreating `/var/backups/berth` verbatim. For an `sftp` repository, use
   your **own** ssh access to the target (a plain `sftp:user@host:path`
   repository string with your default ssh setup) — berth's dedicated key
   and pinned command died with the host.

(1) run `berth provision servers/<name>.yml` — it rebuilds the stack and, with
no local cache, seeds `shared/.env` with FRESH secrets; (2) restore the files
tar (`tar -xzf <pool>-files-<ts>.tar.gz -C <deploy_path>` as root) — this
brings back the ORIGINAL `.env`; (3) pipe the SQL dump back in as above;
(4) run `berth provision` again — it detects that the restored `.env` disagrees
with the fresh cache and reconciles: the database role's password is reset to
the `.env` value and the local cache (including the `APP_KEY` backup) is
re-synced from the file the app actually reads. Without step (4) the app
cannot reach its database and the cache would poison any future re-seed with
a wrong `APP_KEY`. When `~/.berth/` survived, the same sequence simply makes
step (4) report everything satisfied. Each backup directory carries a
`manifest` file recording the engine, database/user names, site user and
`deploy_path` as of the last provision run — a useful starting point, but it
describes the current configuration, not necessarily the one an older archive
was made under; match the pair by its UTC timestamp and, for archives
predating a config change, trust the pair's own `<pool>-meta-<ts>.manifest`
sidecar over the directory manifest.

**Queue snapshot is diagnostic only.** With `valkey_queue: true` each run also takes a
point-in-time RDB snapshot of the site's queue instance (`<pool>-queue-<ts>.rdb`, via
`valkey-cli --rdb` over the queue socket). berth never restores a queue from it. The
instance keeps its own AOF under `/var/lib/berth-valkey/<pool>-queue/` and loads that at
start when the directory survived; a fresh directory starts an empty queue (a `dump.rdb`
placed there is not loaded while AOF is on). Re-creating lost jobs is the application's
responsibility. Keep the snapshot for inspection rather than as a recovery path.

**Limitations:** local by default (offsite is the opt-in below) — backups are root-owned
so they survive a compromised *site*, but without `backups.offsite` a lost *host* loses
them; the DB dump and files tar are independent, so a failed run may leave one without the
other (match artifacts by UTC timestamp); the queue snapshot is not a recovery path (above);
the first dump runs at the next scheduled time (provisioning never runs a backup itself).

### Offsite backups (restic)

`backups.offsite` ships the local artifacts to an encrypted restic
repository nightly (one snapshot of the whole `/var/backups/berth`,
04:15 by default — after the local backups), pruned by the `keep`
policy. Two backends: `s3` (any S3-compatible endpoint) and `sftp`
(a dedicated root ed25519 key; pin the target with `host_key` from
`ssh-keyscan`). The YAML stays secret-free: S3 credentials enter the
local cache once via `berth secret set <server.yml>
offsite_s3_access_key` / `offsite_s3_secret_key`, and the repository
password is generated automatically into the same cache.

To keep several copies **per day** offsite, set a sub-daily
`offsite.schedule` and a matching intra-day retention knob — `keep.daily`
alone collapses each day to its last snapshot:

    backups:
      offsite:
        schedule: "0 */6 * * *"   # push every 6 hours
        keep:
          last: 12                # keep the 12 most recent snapshots
          hourly: 48              # and one per hour for the last 48 hours that have a backup

`keep.last` and `keep.hourly` are additive to `daily`/`weekly`/`monthly`
(restic keeps a snapshot if any policy wants it) and default to off.
`hourly: N` counts the last N hours that contain a snapshot — not a fixed
N-hour window — so gaps in the schedule stretch the retained span.

**The restic password is the backup.** It lives in
`~/.berth/<id>.secrets.json` on the operator machine and in root-owned
`/etc/berth/offsite.env` on the host. Keep a third copy outside both
machines (password manager): losing it means losing every offsite
snapshot, by encryption design. If only the local cache is lost while the
host lives, a provision adopts the password from `/etc/berth/offsite.env`
instead of generating a new one, and warns (naming the repository the file
was written for when it differs from the config). berth generates a
password only when that file does not exist; an existing file that cannot
be read, or holds no readable password, stops the run with the
`berth secret set` recipe. The S3 pair is
not adopted — the run asks for it with `berth secret set` first. Changing
the offsite target later
initializes a NEW repository; snapshots on the old target remain yours
to keep or delete. Removing `backups.offsite` sweeps the script, cron,
env file and host-key pin from the host, but the dedicated sftp keypair
is kept — remove `/root/.ssh/berth_offsite*` manually if unwanted.

## Multiple sites (isolated per domain)

List several `sites:` to host multiple domains on one server. Each site runs
under its **own dedicated OS user**, so a compromise of one site cannot read
another's files (its `deploy_path` is owned by that user, traversable only by
nginx; its PHP-FPM pool, queue worker, cron and — with `valkey: true` — its
Valkey instance, plus the queue instance under `valkey_queue: true`, all run
as that user), and each site gets **its own database + user**. Alongside the seeded `shared/.env`,
berth also seeds the site user's DB client-credentials file — `~/.my.cnf`
(MariaDB) or `~/.pgpass` (PostgreSQL), `0600`, written once and never
rewritten (single exception: when a provision run resets the database
password to a restored `.env`'s value and the file provably still holds
berth's previous credential, it is refreshed to match; an
operator-customized file is never touched) — so `mariadb`, `mariadb-dump`,
`psql` and `pg_dump` run as that user without pasting the password:

```yaml
database:
  engine: postgres        # server-wide engine + source
  source: pgdg
sites:
  - domain: app-one.example.com
    deploy_path: /var/www/app-one
    user: app_one          # optional; derived from the domain when omitted
    database: { name: app_one, user: app_one }
    ssl: true
    ssl_email: admin@example.com
  - domain: app-two.example.com
    deploy_path: /var/www/app-two
    database: { name: app_two, user: app_two }
    ssl: true
    ssl_email: admin@example.com
```

Every site carries its own `database: {name, user}` block, and the OS users
must be distinct. A site without `user:` always runs as its derived
`b_<slug>_<hash>` account, no matter how many sites the config lists.

`shared/.env` is seeded once and never rewritten, so an existing file (an
operator-preseeded one, or one seeded under a different config) could point
the app at a database, role or cache berth never set up while every run
reports green. The `database` step therefore checks, on every run and before
it changes anything on the host, that an existing `shared/.env` agrees with
what berth provisions for the site, and stops the run when it does not:

| Key | Expected value |
| --- | --- |
| `DB_CONNECTION` | a connection of the configured engine — with MariaDB `mariadb` (what berth seeds) or `mysql` (what earlier releases seeded; both reach the same server, but Laravel generates different SQL for each and keeps a separate schema dump per connection), with PostgreSQL `pgsql`. Another value means the app talks to an engine berth does not provision while backups dump the configured one |
| `DB_DATABASE` | the site's `database.name` |
| `DB_USERNAME` | the site's `database.user` |
| `DB_URL` | absent or empty (`DB_URL=`, `""`, `''`, `null` or `(null)`) — Laravel lets a URL override the keys above |
| `REDIS_HOST` (with `valkey: true`) | the site's own socket, `/run/berth-valkey/<pool>/valkey.sock` (`<pool>` is the domain with `.` replaced by `_`) |
| `REDIS_PORT` (with `valkey: true`) | `0` |
| `REDIS_PASSWORD` (with `valkey: true`) | absent or empty: `REDIS_PASSWORD=`, `REDIS_PASSWORD=""`, `REDIS_PASSWORD=''`, `REDIS_PASSWORD=null` or `REDIS_PASSWORD=(null)` — the per-site instance has no password |
| `REDIS_URL` (with `valkey: true`) | absent or empty, as for `DB_URL` — a URL would override the socket above |
| `REDIS_CLIENT` (with `valkey: true`) | absent or `phpredis` — the client that takes the socket path with port `0` |

`REDIS_QUEUE_HOST` and `REDIS_QUEUE_PORT` (seeded under `valkey_queue: true`)
are deliberately not in this table: they are written only when berth first
seeds the file and never checked afterwards, so an existing host gains them
by hand (`REDIS_QUEUE_HOST=/run/berth-valkey/<pool>/queue.sock`,
`REDIS_QUEUE_PORT=0`).

A value may be written unquoted, in double quotes or in single quotes (`DB_USERNAME=appuser`, `DB_USERNAME="appuser"` and `DB_USERNAME='appuser'` all match). Each of these keys must appear on at most one line: a key that appears more than once is refused whatever the values, because a correct line must not vouch for a duplicate the application may read instead (the error says `<KEY> appears <N> times in <path>; keep exactly one line`). A line that assigns one of these keys in another form phpdotenv reads (`export KEY=…`, a quoted name such as `"KEY"=…`, the bare name without `=` (which clears the key), leading whitespace, or spaces around `=`) is refused too, since berth cannot verify it: write the key as the canonical `KEY=value` line. Trailing whitespace is ignored. `DB_URL`, `REDIS_PASSWORD`, `REDIS_URL` and `REDIS_CLIENT` may be missing; any other key that is missing counts as a mismatch. `DB_CONNECTION` is checked first and on its own: when its line is not one the engine accepts, the run stops there. If the line is one of Laravel's own connections (`sqlite`, `mysql`, `mariadb`, `pgsql`, `sqlsrv`) in one of the three accepted spellings, berth recognises it on the host and the error names it; any other line (an inline comment included) is reported as one berth cannot verify. For the other keys the error lists every problem at once — each duplicated key, and each disagreeing key with the line berth expects. Apart from a recognised connection name, no error prints anything from the file. `--force` does not override this check: edit the file and run again.

Each TLS site uses Let's Encrypt by default; set `ssl_mode: selfsigned` on a site
to generate a self-signed certificate instead (no public DNS or `ssl_email`
needed — handy for staging or internal hosts). Renewals are automatic: berth
enables `certbot.timer` and installs a renewal deploy hook that validates and
reloads nginx after every successful renewal, so the renewed certificate is
actually served (not just written to disk). Provisioning with `--ssl-staging`
issues certificates against the Let's Encrypt staging CA; a later run without
the flag detects the staging certificate and automatically re-issues it
against production.

`--skip-ssl` skips the TLS phase entirely — useful when DNS does not point at
the host yet, or on a first run you intend to finish later. Two consequences
worth knowing before you use it. Sites keep serving over plain HTTP until a run
without the flag issues their certificates. And because the run is deliberately
incomplete, it does **not** write the version manifest berth normally leaves at
`/var/lib/berth/manifest`: a truncated run must not attest that the host matches
its config. `berth status` therefore shows the host as `not provisioned` until a
full run finishes, which is the intended signal rather than a defect.

### Removing a site

Delete the site's entry from the YAML and re-run `berth provision`. The next
run removes everything that *serves* the site: its nginx vhost and enabled
symlink, its PHP-FPM pool (for the configured PHP version), its scheduler
cron, its Supervisor programs, its backup script + cron, and — while
`valkey: true` — its Valkey instance. Only files carrying the berth managed
marker are removed; anything foreign is left alone. nginx and PHP-FPM are
then reloaded. `--dry-run` previews every planned removal.

> **Note — site identity never depends on the site count.** A site's OS user
> is `sites[].user` when set, otherwise derived from the domain — growing or
> shrinking the config does not re-own anything. berth also refuses to adopt
> an existing tree silently: when `deploy_path`, `shared/` or `shared/tmp`
> is owned by a different user than the configured one, provisioning fails
> loudly. To keep the existing identity, pin `sites[].user` to the current
> owner (when that owner is a valid, non-reserved site user — otherwise
> migrate). To actually move a site to a new user: create the target account
> first (`useradd -m -s /bin/bash <user>` — the derived account does not
> exist yet at that point), stop the site's queue/daemon processes and —
> with `valkey: true` — its Valkey instance(s) (`systemctl stop
> berth-valkey-<pool>.service`, plus `berth-valkey-<pool>-queue.service`
> under `valkey_queue`), `chown -R` the deploy tree AND the instance data
> directories (`/var/lib/berth-valkey/<pool>` and `<pool>-queue`; the
> `valkey` step refuses a data directory owned by anyone but the site's
> user, `--force` included), then move the deploy key pair and re-own it —
> `install -d -o <user> -g <user> -m 700 /home/<user>/.ssh`, move
> `id_ed25519` and `id_ed25519.pub` there and `chown <user>:<user>` both (a
> bare `mv` keeps the OLD owner, so the new user could not read its 0600
> key while every check stays green). Then run a FULL `berth provision`
> (not `--only`) and finally remove the old account, its sudoers file and
> its home once everything serves.

TLS artifacts are swept automatically: the next provision run deletes the
removed site's Let's Encrypt lineage (`certbot delete`, so the failing
renewal stops cleanly), its ACME webroot and any self-signed material
under `/etc/ssl/berth/`. Only lineages berth issued are touched — a
renewal config whose parameters do not point at berth's ACME webroot
namespace, or whose certificate paths name another lineage, is left alone,
as is any lineage still serving a site's domain or named after a group's
first name (see
[One site, several domains](#one-site-several-domains)). Edges worth
knowing: a site merely switched to `ssl: false`
(still in the config) is NOT swept — its certificate keeps renewing
silently and survives a later flip back; re-adding a REMOVED domain
re-issues from scratch, so mind the Let's Encrypt rate limit
(5 certificates per domain set per 168 h) when removing and re-adding a
site repeatedly; and if certbot itself was uninstalled, the lineage and
its webroot are kept with a warning until certbot returns or you remove
the lineage manually.

**Data and access are deliberately kept** — berth never deletes data
implicitly. Remove manually if you want them gone:

- database + DB user: `DROP DATABASE`/`DROP USER` (MariaDB) or
  `dropdb`/`dropuser` (PostgreSQL)
- the OS account (its home also holds the git deploy key) and its sudoers
  entry: `deluser --remove-home <user>`, `rm /etc/sudoers.d/berth-<user>`
- the application tree: `rm -rf <deploy_path>`
- Valkey state (`/var/lib/berth-valkey/<pool>`, and `<pool>-queue` for the
  queue instance) and backup archives (`/var/backups/berth/<pool>/`) are
  likewise retained

Two related notes: the Valkey step always runs — while `valkey: true` a
removed site's instances are swept as orphans, and `valkey: false` stops and
removes every berth-managed instance (data under `/var/lib/berth-valkey/` is
kept either way; a kept directory that a later site under a different user
would inherit makes that site's provision refuse until it is moved or
removed); and after changing `php.version`, the previous version's FPM unit
and pool files are no longer managed — clean them up manually.

## One site, several domains

A site can answer on more names than its `domain`. List them under `aliases`,
in groups: every name reaches the same deploy path, OS user, PHP-FPM pool and
database, and the application tells them apart by the `Host` header — one
Laravel install serving an admin panel and several shops on their own domains,
for example. Nothing is created per group except its certificate, its ACME
webroot and its nginx server blocks.

```yaml
requires_berth: v1.3.0
nginx:
  reject_unknown_hosts: true          # optional, see "Refusing unknown names" below
sites:
  - domain: panel.example.com         # keeps its own certificate, as before
    deploy_path: /var/www/store
    database: { name: store, user: store }
    ssl: true
    ssl_email: admin@example.com
    aliases:
      - names: [shop.example.net, www.shop.example.net]   # one certificate for both
      - names: [shop.example.org, www.shop.example.org]
        ssl_mode: selfsigned          # optional; omit = the site's ssl_mode
```

A config that uses `aliases` or `nginx.reject_unknown_hosts` needs
`requires_berth: v1.3.0` or later; an older berth then names the release it
needs instead of rejecting the keys.

- **One certificate per group, never shared.** The site's `domain` keeps its
  own certificate, and each group gets one that covers exactly its names, with
  its own server blocks. Issuing, renewing, adding or removing one group's
  certificate never changes another's, and a group that fails does not stop
  the others (see "One failure does not stop the others" below). The names in
  a certificate are public (anyone who connects can read them, and Let's
  Encrypt certificates are logged publicly), so separate certificates also
  mean no certificate links two unrelated domains. Group the names that
  belong together — a shop's apex and its `www` — and give unrelated domains
  groups of their own: when one name's DNS moves away, only its own group's
  renewal fails.
- **The first name is the group's identity.** It names the Let's Encrypt
  lineage (`/etc/letsencrypt/live/<first name>`), the ACME webroot
  (`/var/www/berth-acme/<first name>`) and the self-signed directory
  (`/etc/ssl/berth/<first name>`). Adding or removing a later name re-issues
  the group's certificate with exactly the new list. Reordering the names, or
  dropping the first one, makes another name the identity: the next run issues
  a new certificate and sweeps the old one — mind Let's Encrypt's rate
  limits. Until the new certificate exists, the group is served over plain
  HTTP only — usually just between the `site` and `tls` steps of that run, but
  for as long as the DNS check below skips the group when one of its names
  does not pass it. In that case the old certificate is kept, with a warning,
  until the new one is issued. A lineage berth issued that is named neither
  after a site's domain nor after a group's first name serves nothing berth
  renders, so it is swept; that includes a former site whose domain became a
  later name in a group. A Let's Encrypt lineage that already carries the
  first name but that berth did not issue is never re-issued: the group fails
  with an error until you rename or remove that lineage, or make another name
  the first.
- **Inherited from the site:** the deploy path, user, pool and database,
  `http3`, `cloudflare_only`, the upload limit, the scheduler and the workers.
  A group's server blocks send HSTS when the group's certificate is a Let's
  Encrypt one, as a site's do.
- **Validation:** `names` lists 1–100 hostnames (Let's Encrypt puts at most
  100 names in one certificate) — lowercase, no IP addresses, no wildcards.
  Every hostname appears once in the whole config: site domains and alias
  names share one namespace. A group's `ssl_mode` is `letsencrypt` or
  `selfsigned`. A Let's Encrypt group's names need at least two labels
  (`shop.example.net`, not `shop`); it uses the site's `ssl_email`, which is
  then required even on a self-signed site, and `cloudflare_only` refuses a
  Let's Encrypt group exactly as it refuses a Let's Encrypt site. On an
  `ssl: false` site the groups are plain HTTP, like the site, and `ssl_mode`
  is refused.
- **An alias name has at most 46 characters.** nginx keeps server names in a
  hash whose bucket size defaults to the CPU's cache line, 64 bytes on x86_64;
  one name takes its length plus 2, rounded up to 8, plus 16 bytes of
  overhead, so 46 characters fill a bucket exactly and with 47 `nginx -t`
  fails with `could not build server_names_hash`. berth does not manage
  `server_names_hash_bucket_size` (changing it would touch every host), so it
  refuses longer names when it loads the config. The same bound applies to
  every site's `domain` once the config uses `aliases` or
  `nginx.reject_unknown_hosts`: until a port carries a second server, nginx
  builds no such hash, which is why a config without them keeps the longer
  domains it always accepted.
- **DNS.** Whenever a run needs a Let's Encrypt certificate for a group (none
  yet, inside the renewal window, names changed, a staging one to replace),
  every name must resolve to the host from the machine running berth: at
  least one of its addresses must be the host's, and so must every other
  address in a family the host resolves to (IPv4, IPv6) — Let's Encrypt
  validates over IPv6 first, so a stray AAAA record beside a correct A record
  fails the challenge. An address in a family the host resolves to none of
  (an AAAA record while `host` is an IPv4 address, say) cannot be checked:
  the group is issued, with a warning naming it. If a name does not pass, the
  `tls` step skips that group with a warning and goes on — **even when the
  group already has a certificate**, which keeps serving until it expires.
  The run does not write the version manifest, and `berth status --drift`
  keeps reporting the group until a run can issue. Alias names usually live
  in zones you do not control, and a moved zone or a name added before its
  record must not fail every run. Remove names and add names that do not
  resolve yet in separate runs: while the group is skipped, its certificate
  still holds the removed names, whose challenges no longer reach the group,
  so its automatic renewal fails. The site's own domain keeps the stricter
  rule: skipped with a warning only while it has no certificate yet, an error
  after that, and one of its addresses being the host's is enough.
- **`--ssl-staging`** works per group as it does per site, and a staging run
  never replaces a production certificate — including a group's production
  certificate whose names changed: the next run without the flag re-issues it.
- **One failure does not stop the others.** The `tls` step works through every
  site and group even after one fails, then reports all failures together.
  Sweeping removed certificates waits for a run without failures. The renewal
  hook and certbot's timer are kept in place anyway, so a group that keeps
  failing never stops the other certificates from being reloaded after their
  renewal.
- **Status.** `berth status --json` adds an `aliases` list to each site that
  has groups — each entry's `names` and `cert`, the latter with the same fields
  as the site's `cert`; an `ssl: false` site's groups carry an empty
  `cert.mode`. The drill-down shows a line per group under its site, and the
  CERTS column counts group certificates like site ones.
- **Removing a group:** delete it and re-run `berth provision`. Its server
  blocks go, and its Let's Encrypt lineage (`certbot delete`), ACME webroot
  and self-signed directory are swept like a removed site's — only what berth
  issued is touched.

### Moving a domain onto the host

A group can be tested over HTTPS before its DNS changes, then switched to
Let's Encrypt at the cutover:

1. Add the group with `ssl_mode: selfsigned` and run `berth provision`. Test it
   from your machine without touching DNS — `curl -k` accepts the self-signed
   certificate and `--resolve` sends the request to the host (or put the names
   in your `/etc/hosts`):

   ```bash
   curl -k --resolve shop.example.net:443:203.0.113.10 https://shop.example.net/
   ```

2. Lower the records' TTL (to 300 s, say), then wait at least the old TTL so
   resolvers pick up the short one.
3. Point the names at the host, at a quiet hour.
4. Once they resolve to the host from your machine, set the group's
   `ssl_mode: letsencrypt` (or drop the line on a Let's Encrypt site) and run
   `berth provision`. The `tls` step issues the certificate and serves the
   group's names over HTTPS with it.

Between the DNS switch and that run, visitors see the self-signed
certificate's browser warning — hence the short TTL and the quiet hour. Do not
run step 4 before the names resolve: the run that switches a group to
`letsencrypt` serves it over plain HTTP until its certificate exists, and a
group skipped for DNS stays that way until a later run issues one.

### Refusing unknown names (`nginx.reject_unknown_hosts`)

Without it, nginx answers a request for a name no site serves — or for the
bare IP address — with whichever site it loaded first, and over HTTPS presents
that site's certificate, so a scan of the address learns its name.
`nginx.reject_unknown_hosts: true` adds a catch-all default server,
`/etc/nginx/conf.d/berth-default-server.conf`:

- On port 80, a request for an unknown name, or an HTTP/1.0 request without
  a `Host`, has its connection closed without a response (`return 444`). An
  HTTP/1.1 request without a `Host` is malformed, and nginx answers it with a
  bare `400 Bad Request` that names no nginx version.
- On port 443, a TLS handshake with an unknown or missing SNI is refused
  before any certificate is sent (`ssl_reject_handshake on`). With an HTTP/3
  site the catch-all also takes the QUIC listeners. As the default server it
  carries the site vhosts' TLS protocol, cipher and session settings, which
  govern the handshake on its ports.
- Laravel's `/up` health route — like everything else on the host — answers
  only through a configured name. Point uptime checks at a domain, not at the
  bare address.
- A server block of your own that also claims `default_server` on these ports
  makes `nginx -t` fail; the `site` step reports it.

The knob is server-wide and works without aliases too. With it off (the
default) nginx behaves as before, and a catch-all berth wrote earlier is
removed. A file at that path that berth did not write is never removed; while
the knob is on it stops the run, unless `--force` lets berth overwrite it.

## Beyond v1

`berth site add` (incremental add) and package-manager distribution are planned
for later releases.

## License

[MIT](LICENSE) © 2026 robsonek
