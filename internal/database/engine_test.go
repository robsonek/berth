package database

import (
	"strings"
	"testing"
)

// Only an engine whose server package is an unversioned, default-major
// metapackage may be installed with --no-upgrade: PGDG's postgresql would
// otherwise pull a second major on any later run.
func TestServerPackageTracksMajor(t *testing.T) {
	if !(Postgres{}).ServerPackageTracksMajor() {
		t.Error("postgres: the postgresql metapackage tracks PGDG's default major")
	}
	if (MariaDB{}).ServerPackageTracksMajor() {
		t.Error("mariadb: mariadb-server follows the series pinned by the repo URI")
	}
}

// EnvConnections is what an existing shared/.env may carry as DB_CONNECTION:
// MariaDB accepts Laravel's dedicated mariadb connection (what berth seeds)
// and the mysql one earlier releases seeded — both reach the same server —
// while Postgres accepts pgsql only. The first entry must be the connection
// EnvConnection seeds, or a fresh seed would be refused on the next run.
func TestEnvConnectionsAcceptTheSeedFirst(t *testing.T) {
	want := map[string][]string{
		"mariadb":  {"mariadb", "mysql"},
		"postgres": {"pgsql"},
	}
	if len(registry) != len(want) {
		t.Fatalf("registered engines = %d, want %d (pin the new engine here)", len(registry), len(want))
	}
	for name, eng := range registry {
		got := eng.EnvConnections()
		if strings.Join(got, ",") != strings.Join(want[name], ",") {
			t.Errorf("%s: EnvConnections = %q, want %q", name, got, want[name])
		}
		if driver, _, _, _ := eng.EnvConnection(); len(got) == 0 || got[0] != driver {
			t.Errorf("%s: EnvConnections()[0] = %q, want the seeded %q first", name, got, driver)
		}
	}
}
