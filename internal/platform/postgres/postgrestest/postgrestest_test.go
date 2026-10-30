package postgrestest_test

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
)

func TestURLCreatesDatabaseDroppedAfterTest(t *testing.T) {
	t.Parallel()

	var name string
	t.Run("usa o banco", func(t *testing.T) {
		dbURL := postgrestest.URL(t)
		parsed, err := url.Parse(dbURL)
		if err != nil {
			t.Fatalf("URL devolvida inválida: %v", err)
		}
		name = strings.TrimPrefix(parsed.Path, "/")

		conn, err := pgx.Connect(t.Context(), dbURL)
		if err != nil {
			t.Fatalf("conectando ao banco de teste: %v", err)
		}
		defer func() { _ = conn.Close(t.Context()) }()

		var current string
		if err := conn.QueryRow(t.Context(), "select current_database()").Scan(&current); err != nil || current != name {
			t.Errorf("current_database() = %q, %v; quer %q", current, err, name)
		}
	})
	if t.Skipped() || name == "" {
		return
	}

	conn, err := pgx.Connect(t.Context(), os.Getenv("MIGRATE_DATABASE_URL"))
	if err != nil {
		t.Fatalf("conectando ao banco principal: %v", err)
	}
	defer func() { _ = conn.Close(t.Context()) }()

	var exists bool
	if err := conn.QueryRow(t.Context(), "select exists(select 1 from pg_database where datname = $1)", name).Scan(&exists); err != nil {
		t.Fatalf("consultando pg_database: %v", err)
	}
	if exists {
		t.Errorf("banco %q continua existindo depois do teste", name)
	}
}

func TestAppURLConnectsToSameDatabaseAsRestrictedRole(t *testing.T) {
	t.Parallel()

	dbURL := postgrestest.URL(t)
	conn, err := pgx.Connect(t.Context(), postgrestest.AppURL(t, dbURL))
	if err != nil {
		t.Fatalf("conectando com o papel da aplicação: %v", err)
	}
	defer func() { _ = conn.Close(t.Context()) }()

	parsed, err := url.Parse(dbURL)
	if err != nil {
		t.Fatalf("URL devolvida inválida: %v", err)
	}
	var database string
	var superuser, bypassRLS bool
	err = conn.QueryRow(t.Context(),
		"select current_database(), rolsuper, rolbypassrls from pg_roles where rolname = current_user",
	).Scan(&database, &superuser, &bypassRLS)
	if err != nil {
		t.Fatalf("consultando o papel atual: %v", err)
	}
	if want := strings.TrimPrefix(parsed.Path, "/"); database != want {
		t.Errorf("current_database() = %q, quer %q", database, want)
	}
	if superuser || bypassRLS {
		t.Errorf("papel da aplicação com rolsuper=%v, rolbypassrls=%v; quer os dois falsos", superuser, bypassRLS)
	}
}

func TestURLGivesDistinctDatabases(t *testing.T) {
	t.Parallel()

	if first, second := postgrestest.URL(t), postgrestest.URL(t); first == second {
		t.Errorf("duas chamadas devolveram o mesmo banco: %s", first)
	}
}
