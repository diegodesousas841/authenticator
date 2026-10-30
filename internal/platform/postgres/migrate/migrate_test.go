package migrate_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres"
	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres/postgrestest"
)

// waitTimeout limita as esperas dos testes, para que um defeito no shutdown
// falhe o teste em vez de travá-lo.
const waitTimeout = 5 * time.Second

func TestUpAppliesPendingMigrationsInOrder(t *testing.T) {
	t.Parallel()

	pool := openPool(t)
	m := newMigrator(t, pool, migrations(createTable("a"), createTable("b")), migrate.Config{})

	applied, err := m.Up(t.Context())
	if err != nil || !slices.Equal(applied, []int64{1, 2}) {
		t.Fatalf("Up = %v, %v; quer [1 2]", applied, err)
	}
	assertTables(t, pool, map[string]bool{"a": true, "b": true})

	if again, err := m.Up(t.Context()); err != nil || len(again) != 0 {
		t.Errorf("segundo Up = %v, %v; quer nada aplicado", again, err)
	}
}

func TestStatusReportsAppliedAndPending(t *testing.T) {
	t.Parallel()

	pool := openPool(t)
	if _, err := newMigrator(t, pool, migrations(createTable("a")), migrate.Config{}).Up(t.Context()); err != nil {
		t.Fatalf("Up: %v", err)
	}

	status, err := newMigrator(t, pool, migrations(createTable("a"), createTable("b")), migrate.Config{}).Status(t.Context())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := []migrate.Status{
		{Version: 1, Name: "00001_a.sql", Applied: true},
		{Version: 2, Name: "00002_b.sql", Applied: false},
	}
	if !slices.Equal(status, want) {
		t.Errorf("Status = %+v, quer %+v", status, want)
	}
}

func TestDownRevertsOnlyLastMigration(t *testing.T) {
	t.Parallel()

	pool := openPool(t)
	m := newMigrator(t, pool, migrations(createTable("a"), createTable("b")), migrate.Config{})
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if version, err := m.Down(t.Context()); err != nil || version != 2 {
		t.Fatalf("Down = %d, %v; quer 2", version, err)
	}
	assertTables(t, pool, map[string]bool{"a": true, "b": false})
}

func TestDownWithoutAppliedMigrations(t *testing.T) {
	t.Parallel()

	m := newMigrator(t, openPool(t), migrations(createTable("a")), migrate.Config{})

	if _, err := m.Down(t.Context()); !errors.Is(err, migrate.ErrNothingToRollback) {
		t.Errorf("Down = %v, quer ErrNothingToRollback", err)
	}
}

func TestUpRollsBackFailingMigration(t *testing.T) {
	t.Parallel()

	pool := openPool(t)
	broken := "-- +goose Up\ncreate table c (id int);\nselect * from tabela_que_nao_existe;\n\n-- +goose Down\ndrop table c;\n"
	m := newMigrator(t, pool, migrations(createTable("a"), broken), migrate.Config{})

	applied, err := m.Up(t.Context())
	if err == nil || !slices.Equal(applied, []int64{1}) {
		t.Fatalf("Up = %v, %v; quer [1] e erro", applied, err)
	}
	assertTables(t, pool, map[string]bool{"a": true, "c": false})
}

func TestEmptyMigrationsAreNotAnError(t *testing.T) {
	t.Parallel()

	m := newMigrator(t, openPool(t), fstest.MapFS{}, migrate.Config{})

	if applied, err := m.Up(t.Context()); err != nil || len(applied) != 0 {
		t.Errorf("Up = %v, %v; quer nada aplicado", applied, err)
	}
	if status, err := m.Status(t.Context()); err != nil || len(status) != 0 {
		t.Errorf("Status = %v, %v; quer vazio", status, err)
	}
	if _, err := m.Down(t.Context()); !errors.Is(err, migrate.ErrNothingToRollback) {
		t.Errorf("Down = %v, quer ErrNothingToRollback", err)
	}
}

func TestUpFinishesRunningMigrationAndStopsWhenCanceled(t *testing.T) {
	t.Parallel()

	pool := openPool(t)
	slow := "-- +goose Up\nselect pg_sleep(0.5);\ncreate table a (id int);\n\n-- +goose Down\ndrop table a;\n"
	m := newMigrator(t, pool, migrations(slow, createTable("b")), migrate.Config{ShutdownTimeout: waitTimeout})

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	applied, err := m.Up(ctx)

	if err != nil || !slices.Equal(applied, []int64{1}) {
		t.Fatalf("Up = %v, %v; quer [1] sem erro", applied, err)
	}
	assertTables(t, pool, map[string]bool{"a": true, "b": false})
}

func TestUpAbortsMigrationWhenShutdownTimeoutExpires(t *testing.T) {
	t.Parallel()

	pool := openPool(t)
	stuck := "-- +goose Up\ncreate table a (id int);\nselect pg_sleep(30);\n\n-- +goose Down\ndrop table a;\n"
	m := newMigrator(t, pool, migrations(stuck), migrate.Config{ShutdownTimeout: 50 * time.Millisecond})

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	applied, err := m.Up(ctx)

	if !errors.Is(err, context.DeadlineExceeded) || len(applied) != 0 {
		t.Fatalf("Up = %v, %v; quer nada aplicado e context.DeadlineExceeded", applied, err)
	}
	if elapsed := time.Since(start); elapsed > waitTimeout {
		t.Errorf("Up levou %v, quer menos de %v", elapsed, waitTimeout)
	}
	assertTables(t, pool, map[string]bool{"a": false})
}

func openPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	pool, err := postgres.Open(t.Context(), postgres.Config{URL: postgrestest.URL(t)})
	if err != nil {
		t.Fatalf("postgres.Open: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func newMigrator(t *testing.T, pool *pgxpool.Pool, fsys fs.FS, cfg migrate.Config) *migrate.Migrator {
	t.Helper()

	m, err := migrate.New(pool, fsys, cfg)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return m
}

// migrations monta um FS com uma migração por conteúdo, numeradas a partir de 1
// e nomeadas a, b, c, ...
func migrations(contents ...string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for i, content := range contents {
		name := fmt.Sprintf("%05d_%c.sql", i+1, 'a'+i)
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return fsys
}

func createTable(name string) string {
	return "-- +goose Up\ncreate table " + name + " (id int);\n\n-- +goose Down\ndrop table " + name + ";\n"
}

func assertTables(t *testing.T, pool *pgxpool.Pool, want map[string]bool) {
	t.Helper()

	for table, exists := range want {
		var found bool
		err := pool.QueryRow(t.Context(), "select to_regclass($1) is not null", table).Scan(&found)
		if err != nil {
			t.Fatalf("procurando tabela %s: %v", table, err)
		}
		if found != exists {
			t.Errorf("tabela %s existe = %v, quer %v", table, found, exists)
		}
	}
}
