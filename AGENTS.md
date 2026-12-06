# Notes for coding agents

Short by design. This file lists only the places where the obvious move is the
wrong one. For what berth does and how to configure it, read `README.md`.

## The shape of the code

berth is one pipeline of idempotent **Steps** run over a single SSH connection.
Every step implements:

```go
Name() string
Requires() []string
Check(ctx, RunCtx, *config.Server, ssh.Runner) (CheckResult, error)  // read-only
Apply(ctx, RunCtx, *config.Server, ssh.Runner) error                 // mutates
```

`Apply` runs only when `Check` reports `Satisfied: false`. Steps reach the host
exclusively through the `ssh.Runner` interface, which is what makes them
testable without a server.

**`Check` must be side-effect-free, and this is enforced by test, not by
convention.** `TestChecksAreReadOnly` runs every step's `Check` against modelled
host states and classifies every command it issues. A command that writes fails
the build, naming the step and the command. If your new probe fails it, the fix
is almost always to move the write into `Apply` — not to widen the classifier.

## Traps

**Step order is by REGISTRATION, not topological.** `steps.Pipeline()` returns
the slice in execution order. `Requires()` is consulted only by the `--only`
gate; it never reorders a run. If you add a step, place it in the slice by hand
*and* keep its `Requires()` consistent with that position.

**Never run `go mod tidy`.** It prunes dependencies that are listed ahead of
use. Add dependencies with `go get`.

**Charm v2 import paths are `charm.land/<name>/v2`**, not
`github.com/charmbracelet/...` — that is the v1 path.

**There are zero `//nolint` directives in the tree. Keep it that way.** If the
linter objects, the code changes, not the linter. `golangci-lint` runs in two
passes: the default tree, then with `--build-tags integration`.

**Write the CHANGELOG section before tagging.** The GitHub release body is the
tag's `CHANGELOG.md` section (`.github/scripts/release-notes.sh`), and
`release.yml` fails — before anything is published — when that section is
missing or empty. Rename `[Unreleased]` to `[X.Y.Z] — <date>` first, then tag.

**From v1.0.0 berth follows SemVer.** An incompatible change to any surface
the README's "Versioning" section covers — config keys and defaults, commands
and flags, exit status, `status --json`, the on-host files later binaries read
back, the secret cache — needs a new major (2.0.0), and for this Go module that
also means the `/v2` module path. Prefer the additive change: a new key, flag
or field instead of a changed one.

**A non-zero `Result.ExitCode` is data, not a Go error.** Many probes read
"absent" from a non-zero exit. Check both the error and the code; returning a Go
error where a real host would return exit 1 sends a step down a path it never
takes in production.

**Classifier and probe predicates are allowlists, never denylists.** Where the
code decides whether a command shape is acceptable, it enumerates what is
permitted. Denylists of "bad flags" have failed repeatedly here: a flag can be
spelled `-o value`, `-ovalue`, `--out=value`, or bundled, and one missed
spelling silently permits a write.

**`--force` never bypasses the version-floor stop**, and
`RunCtx.AllowDowngrade` is deliberately NOT scoped to the `--only` target (its
only reader is the always-run `preflight`). The floor is written by
`preflight` Apply before any other host change — never by a Check.

**The host session lock is a contract between binaries, and it lives on an
inode.** Every berth takes `flock(2)` — `flock -n -E 75` — on
`/var/lib/berth/session.lock`. `flock(2)` and `fcntl`/POSIX locks do not
exclude each other on Linux, so a different mechanism or path means no mutual
exclusion between berth versions. Never replace the file (`install`, `mv`,
`rm`, a temp-file swap, `WriteFile`): a new inode lets two sessions hold "the"
lock at once; only append-create (`: >>`), `chown`, `chmod` and an in-place
`>` touch it. Its `root:root 0600` mode is security, not cosmetics — `flock`
needs only a read descriptor, so a file a tenant can open lets that tenant hold
berth off the host. Read-only sessions (`--dry-run`, `status --drift`) never
create the file or `/var/lib/berth`. Steps and the engine never import
`hostlock`: callers wrap the whole engine run in `hostlock.Run`, and steps only
see the guarded `Runner` it hands out. To stop a locked run early, cancel the
context passed to `hostlock.Run` (or a parent of it), never only one derived
inside `fn`: the ssh layer's cancel may close the connection, which ends the
lock too, and with a live parent that reads as a lost lock.

**The `site` step and the `tls` swap must render a vhost byte for byte
alike** — both go through one renderer, and any input not derived from static
config (HSTS from certificate presence, say) can make every `site` run see
endless drift. With alias groups the rule spans the whole vhost file, and
every group's blocks are cert-aware on their own.

**Do not "harden" TLS or SSH by pinning key-exchange lists.** The HTTPS
vhosts set no `ssl_ecdh_curve` on purpose: with OpenSSL 3.5+, which the
`nginx` step requires (`nginx -V`), the default list leads with the hybrid
post-quantum `X25519MLKEM768`. The usual hardening line (`X25519:prime256v1`)
turns that off for every site; `TestNginxKeepsHybridPostQuantumKeyExchange`
fails on it. Likewise the SSH client leaves `KeyExchanges` to x/crypto, whose
default leads with `mlkem768x25519-sha256`
(`TestClientNegotiatesHybridPostQuantumKex`).

## Frozen surfaces

Each of these is pinned by a contract test. Changing one is a BREAKING change
and needs a deliberate changelog entry, because it reclassifies state on every
already-provisioned host or breaks a contract every running binary relies on:

- **The managed-marker text** (`# managed by berth`, `; managed by berth` for
  INI). It is part of the hashed content that drives drift detection, so editing
  it makes every managed file on every host read as unmanaged.
- **The name-derivation functions** — OS user, FPM pool, socket, supervisor
  program, and the rest `TestDerivationsAreFrozen` lists. Never re-derive these
  ad hoc; call the helpers. (Database names and users are config values, not
  derived.)
- **The on-host default values.**
- **The upstream repos' unattended-upgrades identity** — each built-in
  repo's pinned `Origin`, codename (`Suite`) and site (URI host), which
  `base`'s `52berth-unattended-upgrades` matches on. The Sury/PGDG
  `Package-Blacklist` regexes use lookaheads Go's RE2 cannot compile: they
  are verified with Python on a host, never with `regexp` in a unit test.
  Never widen a pattern to `origin=` alone — `site` is what binds it to the
  host berth pins.
- **The host version floor** — `/var/lib/berth/version-floor` and its
  `VERSION=` line; every future berth must read it.
- **The provisioning manifest** — `/var/lib/berth/manifest` and its
  `VERSION=` / `PROVISIONED_AT=` lines, which `berth status` reads back.
- **The local secret cache** — `~/.berth/<id>.secrets.json`: its JSON member
  names (`version`, `endpoint.host`, `endpoint.port`, `secrets`, and
  `migratedTo` on a tombstone), `"version": 1`, and the secret names inside
  it (`console:berth`, `appkey:<dbUser>`, the bare `<dbUser>`, and the three
  `offsite_*` names `berth secret set` takes).
- **The host session lock** — `/var/lib/berth/session.lock`, `root:root 0600`,
  taken with `flock(2)` through `flock -n -E 75` on that path; its content is
  one line of free text for people, or nothing (it is cleared on release, so
  an empty file is the normal "no details" state), never parsed. Every future
  berth must take exactly this lock.

Always write managed files through `templates.Render` / `RenderINI` so the
marker is prepended for you.

## Tests

`FakeRunner` matches **exact** command strings, so step code must emit stable,
matchable commands. Building a command by concatenating in a different order
will fail tests that were passing.

Template output is covered by golden files. After editing a `.tmpl`, run the
package's tests with `-update`, read the resulting diff, then commit it.

The integration suite lives behind the `integration` build tag and needs a real
Debian host, so `go test ./...` never runs it. It is not a substitute for the
unit tests, and the unit tests are not a substitute for it.

## Multi-tenant isolation

One config may describe many sites, and per-site resources are derived
deterministically. Two rules carry the isolation:

- Derive per-site identities with the shared helpers only. Ad-hoc derivation is
  how two sites end up sharing a user, a socket or a database.
- **Per-site sudoers grants are deliberately narrow** — a site user may reload
  PHP-FPM through a fixed wrapper and control its own supervisor programs, and
  nothing else. Widening them breaks the isolation the design exists for.

## Repository conventions

This is a public MIT repository. Code, comments, commit messages and
documentation are **English only** and must contain no host names, IP addresses,
credentials, or other environment-identifying data. Use `example.com` and the
reserved `203.0.113.0/24` range in tests and examples.

Markdown prose (`CHANGELOG.md`, `README.md`, docs, PR bodies) is written one line per paragraph and one line per list item — never hard-wrapped at a fixed column. GitHub renders every newline in a release body as a line break, and the release body is the tag's `CHANGELOG.md` section.

Commands worth knowing:

```bash
make build          # static build with version ldflags
make test           # go test ./...
go test -race ./... # what CI runs
make lint           # golangci-lint, pinned version
gofmt -l .          # must be empty
```
