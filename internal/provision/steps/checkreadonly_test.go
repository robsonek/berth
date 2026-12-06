package steps

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/provision"
	"github.com/robsonek/berth/internal/secret"
	"github.com/robsonek/berth/internal/version/versiontest"
)

// expectedRefusals lists the ONLY steps allowed to return an error under the
// foreign profile, with a substring of the refusal each must give. A refusal is
// a correct outcome there — foreign files and a foreign-owned site tree are
// exactly what the ownership and drift guards exist to reject — but accepting
// ANY error as "intended" would let a genuine failure hide. Under every other
// profile a Check must return nil.
var expectedRefusals = map[string]string{
	// accounts: the same tree-ownership guard as appdirs, and it fires FIRST —
	// accounts.Check runs assertSiteTreeOwners as a tree-safety preflight
	// BEFORE any managed-file probe (accounts.go: an existing tree under a
	// different identity must refuse before any account, key or sudoers is
	// created), so under foreign the owner refusal is the one the step means
	// to give, not the drift policy's.
	"accounts": "owned by",
	"appdirs":  "owned by",
	// hardening: a foreign sshd drop-in at berth's path aborts unless --force
	// (standard managed-file drift policy — the sshd_config.d probe is the
	// first managed file hardening.Check classifies).
	"hardening": "not managed by berth",
	"site":      "not managed by berth",
	// nginx: a foreign file at the gzip drop-in path aborts unless --force
	// (nginx.go: checkNginxGzip runs FIRST and unconditionally, ahead of the
	// installed/running probes, so the refusal lands on a fresh host too).
	// Guard order verified: the drop-in's cat is the step's second command,
	// right after the nginx.conf shape probe, which only reads.
	"nginx": "not managed by berth",
	// composer: a foreign file at the self-update cron path aborts unless
	// --force (composer.go: checkComposerCron runs FIRST and unconditionally,
	// ahead of the install probe, so the refusal lands on a fresh host too).
	// Guard order verified: the cron's cat is the step's first command.
	"composer": "not managed by berth",
	// preflight: the foreign apt lock-timeout drop-in aborts unless --force —
	// deliberate (preflight.go: without this gate even `--only identity` would
	// clobber a foreign file, preflight being always-run).
	"preflight": "not managed by berth",
	// base: a foreign 20auto-upgrades aborts unless --force (systembase.go —
	// content outside the stockAutoUpgrades adoption allowlist is operator
	// intent, the exact case the drift policy exists to protect).
	"base": "not managed by berth",
	// apt: a foreign file at a DECLARED repo's source-list path aborts unless
	// --force (aptextras.go, standard managed-file policy). Undeclared foreign
	// files in the namespace are merely skipped — the refusal is only for the
	// path berth is about to write.
	"apt": "not managed by berth",
	// php: a foreign file at the OPcache drop-in path aborts unless --force —
	// the FIRST managed file php.Check classifies. Guard order verified: the
	// version-exclusivity probe and the sury-linger probe run earlier but
	// both read clean under this profile (no foreign pools, no sury list),
	// so the drift policy's refusal is the one the step means to give.
	"php": "not managed by berth",
	// valkey: a foreign file at the per-site instance-unit path aborts unless
	// --force. Guard order verified: pkgInstalled and the stock-service
	// probes are data-only; the per-site checkManagedFile is the first guard
	// that can refuse.
	"valkey": "not managed by berth",
	// tuning: a foreign file at the MariaDB drop-in path aborts unless
	// --force. Guard order verified: the RAM guard runs first but reads
	// clean from /proc/meminfo; checkTuned's managedFileSatisfied is the
	// first refusal.
	"tuning": "not managed by berth",
	// backups: a foreign file at the per-site backup-script path aborts
	// unless --force — the FIRST managed file backups.Check classifies
	// (managedFileOK on the script). Guard order verified: the engine lookup
	// and renders are local; the script's cat is the step's first remote
	// probe, so the refusal is the very first command's verdict.
	"backups": "not managed by berth",
	// offsite: a foreign file at /etc/berth/offsite.env aborts unless
	// --force. Guard order verified: pkgInstalled(restic) and the /etc/berth
	// stat are data-only reads, the secret-cache load is local (and the
	// fixture cache is healthy — a missing s3 credential would be a
	// WORKSTATION error, deliberately not modelled; see contractServer);
	// the env file's managedFileOK is the first guard that can refuse.
	"offsite": "not managed by berth",
	// tls: a foreign file at the certbot renewal deploy hook aborts unless
	// --force. Guard order verified: orphan discovery and the renewal-conf
	// parse only read; the certificate loop returns UNSATISFIED (not an
	// error) on any cert state — the foreign model deliberately carries a
	// valid certificate so the Check gets PAST that loop to the hook's
	// checkManagedFile, the step's only refusing guard.
	"tls": "not managed by berth",
	// Task 5 completes this map from the discovery run. Every entry must be a
	// refusal the step MEANS to give, never a symptom of an incomplete model.
	// database deliberately has NO entry: its foreign truth is a tree berth
	// never provisioned (no shared/.env), where the step honestly reports
	// "credential not yet persisted" — unsatisfied, not a refusal. manifest
	// has none either: /var/lib/berth is berth-exclusive, so there is no
	// foreign-file story for it to refuse over.
}

// refusalsFor returns the foreign-profile error policy for one variant.
// baseline IS expectedRefusals; a variant adds or drops entries exactly where
// its config changes which refusing guards exist, and guard 4c still demands
// every remaining entry be OBSERVED, per variant.
func refusalsFor(variant string) map[string]string {
	m := maps.Clone(expectedRefusals)
	switch variant {
	case "maximal":
		// system: with system.swap declared, foreign's unmarked /swapfile
		// fstab line walks checkSwap's conflict guard (system.go) — the
		// swap-file ownership rule (berth adopts only what it can prove it
		// created), and the FIRST guard the step's Check reaches, ahead of
		// the swappiness drop-in's drift classify.
		m["system"] = "not managed by berth"
		// supervisor: with workers: running the boot-ordering drop-in is
		// berth's to write, so foreign's operator file at its path aborts
		// unless --force (standard managed-file policy). Guard order
		// verified: pkgInstalled and serviceUp are data-only; the drop-in
		// classify is the step's only refusing guard. (Dormant variants
		// carry a foreign file there too, which their Check must NOT
		// refuse — a file berth did not write is never drift there.)
		m["supervisor"] = "not managed by berth"
		// site: baseline's entry holds with the same substring, from a
		// different guard — with nginx.reject_unknown_hosts the catch-all
		// default server's unconditional classify (site.go) runs ahead of
		// the managed-file loop, so foreign's operator file there is what
		// refuses. Guard order verified: the per-unit cert probes, the
		// release probe, the program listing and the three orphan listings
		// before it only read.
	case "postgres":
		// tuning is registered only for the mariadb engine (registry.go), so
		// there is no Check to refuse — keeping the entry would be exactly
		// the dead allowance guard 4c exists to reject.
		delete(m, "tuning")
	case "upstream":
		// nginx: baseline's entry holds here too — the gzip drop-in classify
		// still refuses first; with nginx.source=nginx a foreign file at
		// nginx.org's source-list path (ownRepoUpToDate, aptrepo.go) and a
		// foreign sites bridge would refuse with the same substring later.
		// database: with database.source=mariadb, a foreign file at the
		// MariaDB repo's source-list path aborts unless --force (the same
		// ownRepoUpToDate). Guard order verified: the cache preflight is
		// local and healthy, assertEnvEngineMatch finds no .env under
		// foreign (none is modelled there), pkgInstalled is data-only — so
		// the list classify is the first refusal, BEFORE the "credential not
		// yet persisted" verdict that keeps baseline's database entry-less.
		m["database"] = "not managed by berth"
		// php: same substring as baseline, a different guard — with
		// php.source=sury the Surý source-list classify (ownRepoUpToDate)
		// runs BEFORE the installed early-return and the OPcache drop-in
		// (php.go: ordering load-bearing, so a foreign list refuses even on
		// a fresh host), so under foreign it is the sury list that refuses.
		// Guard order verified: the version-exclusivity probe reads clean
		// (no foreign pools modelled).
		m["php"] = "not managed by berth"
	}
	return m
}

// wantStepsFor returns guard 1's exact pipeline step-set for one variant —
// per variant because registration is config-gated (tuning is registered
// only for the mariadb engine).
func wantStepsFor(variant string) []string {
	steps := []string{
		"identity", "preflight", "base", "system", "apt", "php", "nginx",
		"composer", "valkey", "supervisor", "accounts", "hardening", "appdirs",
		"database", "site", "tls", "tuning", "backups", "offsite", "restarts",
		"manifest",
	}
	if variant == "postgres" {
		steps = slices.DeleteFunc(steps, func(s string) bool { return s == "tuning" })
	}
	return steps
}

// TestChecksAreReadOnly is the contract.
//
// THE PROMISE IT ENFORCES: every command a Check issues is read-only, except
// THREE named writers — `nginx -t` (as root may create a missing log file),
// `php-fpm<ver> -t` (appends a notice to the PHP-FPM log) and `certbot
// certificates` (appends its certificate inventory to certbot's own log and
// touches its lock files; measured on certbot 4.0.0, Debian 13). All three
// are evidence-backed, and Guard 4b below requires each to be OBSERVED, so
// none can rot into an unexercised allowance. (The valkey PING probe was the
// fourth: its `runuser` wrapper logged a PAM session pair to the journal per
// invocation. It runs through `setpriv` now — no PAM, nothing written — so
// it is classified a plain read and runuser is rejected outright.)
//
// WHAT THIS DOES NOT PROVE — read before trusting it. It does not prove a Check
// is read-only on a REAL host. It proves that the commands a Check ISSUES under
// five modelled states fall in a classified set. Three gaps remain: a path none
// of the profiles×variants visits; a shape the model answers so generically that
// it masks a branch; and a Go-side effect that never reaches the Runner at all —
// a Check calling os.WriteFile, os/exec or a network API is invisible here. The
// fleet-status spec's original "strictly read-only" claim was wrong in exactly
// this way, so this test states its limits rather than implying it has none.
//
// SUDO'S LOGGING IS OUTSIDE THE PROMISE, categorically: it is an
// authentication record THAT berth was invoked, kept by the host's auditing
// subsystem, not a change to anything the promise covers — the server's
// configuration, data, packages, services or certificates. It is unavoidable
// for any tool that does privileged work, and it accompanies every command
// alike whether the sudo was added below the seam by the transport (berth's
// Runner wraps every command in `sudo -n -- /bin/sh -c …` on a non-root
// connection, internal/ssh/client.go — the normal case) or written into the
// command text by a step (the postgres engine's `sudo -u postgres psql`
// probe). That is why the probe is classified a READ on an exact allowlist
// rather than a fourth exception: the exception list names commands that
// change covered state, and an authentication record is not one — putting it
// there would misfile a property of doing privileged work at all as a
// property of one shape. For scale, not as the argument: the wrapper's
// logging measures three journal lines per command (its command line plus a
// pam_unix session pair) on a provisioned Debian 13 host, so a drift sweep
// leaves over a hundred lines purely by working over SSH. The line this
// draws is between the unavoidable record of privileged invocation and
// avoidable writes: the valkey probe's runuser wrapper carried an AVOIDABLE
// PAM session pair — setpriv does the same credential change without it —
// which is why that one was engineered away rather than excused.
func TestChecksAreReadOnly(t *testing.T) {
	// A release version, so preflight's version-floor probe is part of the
	// contract: under `go test` the version is "dev", which skips it.
	versiontest.Set(t, "1.0.0")
	for _, variant := range contractVariants {
		t.Run(variant, func(t *testing.T) { checksAreReadOnly(t, variant) })
	}
}

// checksAreReadOnly runs the full contract for ONE variant: every guard below
// applies per variant, so a violation names its configuration via the subtest
// and its own message.
func checksAreReadOnly(t *testing.T, variant string) {
	srv := variantServer(t, variant)
	pipeline := Pipeline(srv, secret.NewRedactor(), false)
	expectedRefusals := refusalsFor(variant)

	// Guard 1: the pipeline must be EXACTLY the expected set, by name. A count
	// alone would pass if one step were replaced by a duplicate of another, and
	// a new conditionally-registered step could be omitted while the old total
	// still matched.
	wantSteps := wantStepsFor(variant)
	var gotSteps []string
	for _, st := range pipeline {
		gotSteps = append(gotSteps, st.Name())
	}
	sort.Strings(gotSteps)
	wantSorted := append([]string(nil), wantSteps...)
	sort.Strings(wantSorted)
	if strings.Join(gotSteps, ",") != strings.Join(wantSorted, ",") {
		t.Fatalf("pipeline steps changed under the %q config.\n got: %v\nwant: %v\n"+
			"If a step was added, add it to wantStepsFor AND make sure variantServer()\n"+
			"registers it — otherwise this contract silently skips it.", variant, gotSteps, wantSorted)
	}

	type key struct{ step, profile string }
	issued := map[key]int{}
	// sawException is keyed on the FULL command text, not its first word: a
	// first-word key would let a future exception command merely STARTING
	// with "nginx" satisfy the observed-assertion below.
	sawException := map[string]bool{} // exact exception command -> observed
	sawRefusal := map[string]bool{}   // step -> refused under foreign with the expected substring
	sawGPG := false
	var violations []string
	add := func(format string, a ...any) { violations = append(violations, fmt.Sprintf(format, a...)) }

	for _, profile := range fakeHostProfiles {
		for _, st := range pipeline {
			h := newFakeHost(t, profile, srv)
			r := newRecordingRunner(h)
			rc := provision.RunCtx{FullRun: true}
			if profile == "foreign" {
				// Force changes whether an aggregating Check continues past the
				// unmanaged-file refusal, so foreign is run BOTH ways below.
				rc.Force = false
			}

			_, checkErr := st.Check(context.Background(), rc, srv, r)

			// Guard 2: every command must have been answerable, regardless of
			// what the Check returned. A Check may swallow a probe error
			// (sshdConflictSources degrades deliberately), so the Check's own
			// error is not a reliable signal.
			for _, u := range r.unanswered() {
				add("%s.Check asked the fake host a question it cannot answer under %q:\n"+
					"    %s\n"+
					"  Teach answer() in fakehost_runner_test.go this shape so the Check can\n"+
					"  complete. Until then this profile's coverage of %s.Check is a PREFIX.",
					st.Name(), profile, u, st.Name())
			}

			// Guard 3: the error policy, per profile.
			switch {
			case profile == "foreign":
				if checkErr != nil {
					switch want, allowed := expectedRefusals[st.Name()]; {
					case !allowed:
						add("%s.Check errored under %q but is not in expectedRefusals:\n    %v\n"+
							"  Either this is the refusal the step MEANS to give — add it with the\n"+
							"  substring to match — or the model is incomplete and the error is a symptom.",
							st.Name(), profile, checkErr)
					case !strings.Contains(checkErr.Error(), want):
						add("%s.Check's refusal under %q changed:\n    got:  %v\n    want substring: %q",
							st.Name(), profile, checkErr, want)
					default:
						sawRefusal[st.Name()] = true
					}
				}
			case checkErr != nil:
				add("%s.Check errored under %q, where a verdict is required:\n    %v\n"+
					"  Only the foreign profile may produce refusals. An error here means the\n"+
					"  fixture or the model cannot drive this Check to a verdict.",
					st.Name(), profile, checkErr)
			}

			// A Check must never write a file, whatever its verdict.
			for _, w := range r.writes() {
				add("%s.Check called WriteFile(%s) under %q — a Check must never write.",
					st.Name(), w.Path, profile)
			}

			for _, rec := range r.recorded() {
				issued[key{st.Name(), profile}]++
				verdict, detail := classifyCommand(rec.cmd, rec.stdin)
				switch verdict {
				case cmdReadOnly, cmdAudited:
					// allowed
				case cmdException:
					sawException[rec.cmd] = true
				default:
					add("%s.Check issued a REJECTED command under %q:\n    %s\n  reason: %s\n"+
						"  A Check must be side-effect-free. Either move this to Apply, or — if it\n"+
						"  genuinely only reads — add its exact shape to cmdclass_test.go with a\n"+
						"  one-line justification. If it is a generated script, register its exact\n"+
						"  text in auditedScripts after reading every command inside it.",
						st.Name(), profile, rec.cmd, detail)
				}
				if strings.HasPrefix(rec.cmd, "gpg ") {
					sawGPG = true
				}
			}
		}
	}

	// Guard 4a: no step may be silently unexercised. identity is the one step
	// that legitimately issues nothing — its Check discards the Runner in its
	// signature — but it is still INVOKED above and must have recorded zero.
	for _, st := range pipeline {
		total := 0
		for _, profile := range fakeHostProfiles {
			total += issued[key{st.Name(), profile}]
		}
		switch st.Name() {
		case "identity":
			if total != 0 {
				add("identity.Check issued %d command(s). Its signature discards the Runner today;\n"+
					"  if that changed, it must join the classified set rather than stay excluded.", total)
			}
		default:
			if total == 0 {
				add("%s.Check issued NO commands under any profile — either the harness never\n"+
					"  reached it, or it returns before probing. Both make this contract vacuous\n"+
					"  for that step.", st.Name())
			}
		}
	}

	// Guard 4b: the declared exceptions must have been OBSERVED. Declaring
	// nginx -t and php-fpm -t as exceptions proves nothing if no profile ever
	// reaches them — which is precisely what the first draft of this plan got
	// wrong: site.Check returns at its first unsatisfied managed file, before
	// the validators, so a shallow converged profile never recorded either.
	if !sawException["nginx -t"] {
		add("nginx -t was never observed. It is declared an exception, so a run that never\n" +
			"  reaches it proves nothing about it. Make the converged profile deep enough that\n" +
			"  site.Check gets past its managed-file loop to the validators.")
	}
	// The php validator's command embeds the fixture's php.version, so the
	// key is derived from the same fixture the pipeline ran with — a version
	// bump changes both sides together.
	if phpFpmT := "php-fpm" + srv.PHP.Version + " -t"; !sawException[phpFpmT] {
		add("%q was never observed — same reason as nginx -t above. (The key derives from\n"+
			"  the fixture's php.version %q; if the version changed, the exception command\n"+
			"  changed with it.)", phpFpmT, srv.PHP.Version)
	}
	// The third exception — the measured log-append writer, and the biggest
	// of the three — must be observed too: tls.Check's certStatus reaches it
	// on every profile with a Let's Encrypt site, so a run that never
	// records it means the tls model regressed.
	if !sawException["certbot certificates"] {
		add("certbot certificates was never observed — same reason as nginx -t above.\n" +
			"  tls.Check's certStatus issues it for every letsencrypt site; if no profile\n" +
			"  reaches it, the tls model regressed.")
	}
	// There is no fourth exception any more: the valkey PING probe's runuser
	// wrapper (a PAM session pair in the journal per invocation) was replaced
	// by setpriv, which writes nothing, so the probe is judged a plain read
	// by the tables. Its coverage is not lost — the fake host still answers
	// only the exact probe shape, and TestConvergedIsGenuinelySatisfied
	// requires valkey.Check to reach Satisfied, which needs the PONG.
	// Guard 4c, the symmetry of 4b for the OTHER allowance this contract
	// grants: every expectedRefusals entry must have been observed under
	// foreign. An entry nobody exercises is a dead allowance — if a model or
	// production change made the step stop refusing, the contract would stay
	// green while the ownership/drift guard it documents went untested.
	for _, step := range slices.Sorted(maps.Keys(expectedRefusals)) {
		if !sawRefusal[step] {
			add("%s is in expectedRefusals but never refused under %q — the entry is dead.\n"+
				"  Either the foreign model no longer walks that step's refusing guard, or the\n"+
				"  step stopped refusing; both mean the documented guard went unexercised.",
				step, "foreign")
		}
	}
	// And the gpg keyring probe, the original offender this contract exists for.
	if !sawGPG {
		add("the gpg keyring probe was never observed. variantServer() must declare an apt\n" +
			"  repo whose source list and keyring are reachable, or the command that started\n" +
			"  this whole line of work is not actually covered.")
	}

	for _, st := range pipeline {
		row := st.Name() + ":"
		for _, profile := range fakeHostProfiles {
			row += fmt.Sprintf("  %s=%d", profile, issued[key{st.Name(), profile}])
		}
		t.Log(row)
	}

	if len(violations) > 0 {
		out := ""
		for i, v := range violations {
			out += fmt.Sprintf("[%d] %s\n\n", i+1, v)
		}
		t.Fatalf("read-only Check contract violated under the %q config in %d place(s):\n\n%s", variant, len(violations), out)
	}
}

// TestConvergedIsGenuinelySatisfied pins what makes the converged profile
// worth its name: every Check must reach a genuine Satisfied:true there — a
// profile that merely avoids errors would let the contract's deepest paths
// (site's validators, the value-agreement probes, the runtime tails) go
// unwalked while everything stayed green. Exactly ONE step is exempt, for a
// structural reason, and its Reason is pinned so a second unsatisfied step
// can never hide behind it: preflight is AlwaysRun with a deliberately
// unsatisfied Check (it re-runs apt-get update every run by design), so it
// cannot be converged by definition. identity is deliberately NOT exempt —
// its earlier "tombstone missing" verdict was a modelling gap, not a
// property, and contractServer now converges the local cache identity with
// the step's own Apply.
func TestConvergedIsGenuinelySatisfied(t *testing.T) {
	// A release version, so preflight's version-floor probe is part of the
	// contract: under `go test` the version is "dev", which skips it.
	versiontest.Set(t, "1.0.0")
	for _, variant := range contractVariants {
		t.Run(variant, func(t *testing.T) {
			srv := variantServer(t, variant)
			wantUnsatisfied := map[string]string{
				"preflight": "Debian 13 detected",
			}
			for _, st := range Pipeline(srv, secret.NewRedactor(), false) {
				r := newRecordingRunner(newFakeHost(t, "converged", srv))
				res, err := st.Check(context.Background(), provision.RunCtx{FullRun: true}, srv, r)
				if err != nil {
					t.Errorf("%s.Check under converged (%q config): %v", st.Name(), variant, err)
					continue
				}
				if want, exempt := wantUnsatisfied[st.Name()]; exempt {
					if res.Satisfied || !strings.Contains(res.Reason, want) {
						t.Errorf("%s.Check under converged (%q config) = (satisfied=%v, %q) — the exemption expects an unsatisfied verdict mentioning %q; if the step changed, re-argue the exemption rather than widening it",
							st.Name(), variant, res.Satisfied, res.Reason, want)
					}
					continue
				}
				if !res.Satisfied {
					t.Errorf("%s.Check is not Satisfied under converged (%q config: %q) — the profile no longer converges this step, so its Check tail is unwalked and the contract's coverage silently shrank",
						st.Name(), variant, res.Reason)
				}
			}
		})
	}
}

// TestChecksAreReadOnlyUnderForce covers the one RunCtx flag that changes
// control flow rather than just content: Force lets an aggregating Check
// continue PAST the unmanaged-file refusal, reaching commands the plain foreign
// run never gets to. SSLStaging and FullRun:false change content and messages
// rather than which commands are issued, so they stay deferred.
//
// The main run's invariants apply here IN FULL — classifying the recorded
// commands alone is not enough. A WriteFile inside an `if rc.Force` branch, a
// probe only that branch issues (which the model cannot answer), or a step
// that suddenly records nothing would all be invisible to the five primary
// runs, because they never take these branches.
func TestChecksAreReadOnlyUnderForce(t *testing.T) {
	// A release version, so preflight's version-floor probe is part of the
	// contract: under `go test` the version is "dev", which skips it.
	versiontest.Set(t, "1.0.0")
	for _, variant := range contractVariants {
		t.Run(variant, func(t *testing.T) { checksAreReadOnlyUnderForce(t, variant) })
	}
}

func checksAreReadOnlyUnderForce(t *testing.T, variant string) {
	srv := variantServer(t, variant)
	// The error policy under Force: the managed-file drift refusals ("not
	// managed by berth") are exactly what Force bypasses, so the steps that
	// refuse under plain foreign must reach a verdict here — EXCEPT the two
	// tree-ownership guards, which are documented as not bypassable with
	// --force (accounts.go, appdirs.go) and must keep refusing, in EVERY
	// variant (the maximal system refusal is a drift-policy takeover, so
	// Force bypasses it like the rest). Both sides are asserted: an
	// unexpected error and a missing refusal each fail.
	forceRefusals := map[string]string{
		"accounts": "owned by",
		"appdirs":  "owned by",
	}
	var violations []string
	add := func(format string, a ...any) { violations = append(violations, fmt.Sprintf(format, a...)) }
	for _, st := range Pipeline(srv, secret.NewRedactor(), false) {
		r := newRecordingRunner(newFakeHost(t, "foreign", srv))
		_, checkErr := st.Check(context.Background(), provision.RunCtx{FullRun: true, Force: true}, srv, r)

		// Guard 2, as in the main run: every command must have been
		// answerable, whatever the Check returned.
		for _, u := range r.unanswered() {
			add("%s.Check under foreign+Force asked the fake host a question it cannot answer:\n"+
				"    %s\n"+
				"  Teach answer() in fakehost_runner_test.go this shape — the Force branch is\n"+
				"  the ONLY place it is exercised, so an unanswered command truncates exactly\n"+
				"  the coverage this pass exists for.", st.Name(), u)
		}

		// Guard 3, the Force error policy.
		switch want, mustRefuse := forceRefusals[st.Name()]; {
		case checkErr != nil && !mustRefuse:
			add("%s.Check errored under foreign+Force:\n    %v\n"+
				"  Force bypasses the drift-policy refusals, so only the tree-ownership\n"+
				"  guards (accounts, appdirs) may refuse here.", st.Name(), checkErr)
		case checkErr != nil && !strings.Contains(checkErr.Error(), want):
			add("%s.Check's refusal under foreign+Force changed:\n    got:  %v\n    want substring: %q",
				st.Name(), checkErr, want)
		case checkErr == nil && mustRefuse:
			add("%s.Check did NOT refuse under foreign+Force — its ownership guard is\n"+
				"  documented as not bypassable with --force, so a pass here means that\n"+
				"  guard regressed.", st.Name())
		}

		// A Check must never write, whatever the flags.
		for _, w := range r.writes() {
			add("%s.Check called WriteFile(%s) under foreign+Force — a Check must never write.",
				st.Name(), w.Path)
		}

		// Non-vacuous, as in Guard 4a: identity issues nothing by signature,
		// every other step must have probed SOMETHING or this pass proves
		// nothing about it.
		if n := len(r.recorded()); st.Name() == "identity" && n != 0 {
			add("identity.Check issued %d command(s) under foreign+Force; its signature discards the Runner today.", n)
		} else if st.Name() != "identity" && n == 0 {
			add("%s.Check issued NO commands under foreign+Force — the pass is vacuous for it.", st.Name())
		}

		for _, rec := range r.recorded() {
			if v, detail := classifyCommand(rec.cmd, rec.stdin); v == cmdRejected {
				add("%s.Check under foreign+Force issued a REJECTED command:\n    %s\n  reason: %s",
					st.Name(), rec.cmd, detail)
			}
		}
	}
	if len(violations) > 0 {
		out := ""
		for i, v := range violations {
			out += fmt.Sprintf("[%d] %s\n\n", i+1, v)
		}
		t.Fatalf("read-only contract violated under foreign+Force (%q config) in %d place(s):\n\n%s", variant, len(violations), out)
	}
}
