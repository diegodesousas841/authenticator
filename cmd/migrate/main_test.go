package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/migrations"
)

const testURL = "postgres://postgres:5432/app"

func TestLoadConfigUsesDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(env(map[string]string{"MIGRATE_DATABASE_URL": testURL}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.DatabaseURL != testURL || cfg.ShutdownTimeout != migrate.DefaultShutdownTimeout {
		t.Errorf("loadConfig() = %+v, quer a URL e o prazo padrão", cfg)
	}
}

func TestLoadConfigReadsShutdownTimeout(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(env(map[string]string{"MIGRATE_DATABASE_URL": testURL, "MIGRATE_SHUTDOWN_TIMEOUT": "3s"}))
	if err != nil || cfg.ShutdownTimeout != 3*time.Second {
		t.Errorf("loadConfig() = %+v, %v; quer 3s", cfg, err)
	}
}

func TestLoadConfigRequiresDatabaseURL(t *testing.T) {
	t.Parallel()

	if _, err := loadConfig(env(nil)); err == nil {
		t.Error("loadConfig sem MIGRATE_DATABASE_URL deveria falhar")
	}
}

func TestLoadConfigRejectsInvalidShutdownTimeout(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"dez", "0s", "-1s"} {
		getenv := env(map[string]string{"MIGRATE_DATABASE_URL": testURL, "MIGRATE_SHUTDOWN_TIMEOUT": value})
		if _, err := loadConfig(getenv); err == nil {
			t.Errorf("MIGRATE_SHUTDOWN_TIMEOUT=%q deveria ser rejeitado", value)
		}
	}
}

func TestParseCommand(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args []string
		want command
		ok   bool
	}{
		{[]string{"up"}, command{name: "up"}, true},
		{[]string{"down"}, command{name: "down"}, true},
		{[]string{"status"}, command{name: "status"}, true},
		{[]string{"create", "cria_pedidos"}, command{name: "create", arg: "cria_pedidos"}, true},
		{nil, command{}, false},
		{[]string{"redo"}, command{}, false},
		{[]string{"up", "extra"}, command{}, false},
		{[]string{"create"}, command{}, false},
		{[]string{"create", "a", "b"}, command{}, false},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()

			got, err := parseCommand(tt.args)
			if ok := err == nil; ok != tt.ok || got != tt.want {
				t.Errorf("parseCommand(%q) = %+v, %v; quer %+v, ok=%v", tt.args, got, err, tt.want, tt.ok)
			}
		})
	}
}

func TestRunUpAndStatus(t *testing.T) {
	t.Parallel()

	getenv := env(map[string]string{"MIGRATE_DATABASE_URL": postgrestest.URL(t)})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := run(logger, io.Discard, getenv, []string{"up"}); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	var out bytes.Buffer
	if err := run(logger, &out, getenv, []string{"status"}); err != nil {
		t.Fatalf("migrate status: %v", err)
	}
	if strings.Contains(out.String(), "pendente") {
		t.Errorf("status depois do up ainda tem pendentes:\n%s", out.String())
	}
}

// TestEmbeddedMigrationsRoundTrip garante que toda migração de migrations/
// aplica, desfaz e aplica de novo, ou seja, que cada Down desfaz o seu Up.
func TestEmbeddedMigrationsRoundTrip(t *testing.T) {
	t.Parallel()

	pool, err := postgres.Open(t.Context(), postgres.Config{URL: postgrestest.URL(t)})
	if err != nil {
		t.Fatalf("postgres.Open: %v", err)
	}
	defer pool.Close()
	m, err := migrate.New(pool, migrations.FS, migrate.Config{})
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()

	applied, err := m.Up(t.Context())
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	for range applied {
		if _, err := m.Down(t.Context()); err != nil {
			t.Fatalf("Down: %v", err)
		}
	}
	if _, err := m.Down(t.Context()); !errors.Is(err, migrate.ErrNothingToRollback) {
		t.Fatalf("Down depois de desfazer tudo = %v, quer ErrNothingToRollback", err)
	}
	if again, err := m.Up(t.Context()); err != nil || len(again) != len(applied) {
		t.Errorf("segundo Up = %d migrações, %v; quer %d", len(again), err, len(applied))
	}
}

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}
