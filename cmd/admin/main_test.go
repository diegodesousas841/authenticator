package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/internal/system/application"
	"github.com/diegodesousas841/authenticator/migrations"
)

const (
	// testKeyEncryptionKey é uma chave mestra falsa de 32 bytes, só do teste.
	testKeyEncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	rootPassword         = "senha-longa-do-root" //nolint:gosec // G101: senha falsa, só do teste
)

// migratedAppURL devolve a URL de um banco migrado com o papel da aplicação.
func migratedAppURL(t *testing.T) string {
	t.Helper()
	dbURL := postgrestest.URL(t)
	owner, err := postgres.Open(t.Context(), postgres.Config{URL: dbURL})
	if err != nil {
		t.Fatalf("abrindo o pool do dono: %v", err)
	}
	defer owner.Close()
	m, err := migrate.New(owner, migrations.FS, migrate.Config{})
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("aplicando as migrações: %v", err)
	}
	return postgrestest.AppURL(t, dbURL)
}

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func bootstrapEnv(dbURL string) map[string]string {
	return map[string]string{"DATABASE_URL": dbURL, "ADMIN_PASSWORD": rootPassword, "KEY_ENCRYPTION_KEY": testKeyEncryptionKey}
}

var bootstrapArgs = []string{"bootstrap", "-email", "root@acme.com", "-name", "Root"}

func TestBootstrapCreatesTheSystemTenantOnlyOnce(t *testing.T) {
	t.Parallel()

	values := bootstrapEnv(migratedAppURL(t))
	var out bytes.Buffer
	if err := run(t.Context(), slog.New(slog.DiscardHandler), &out, env(values), bootstrapArgs); err != nil {
		t.Fatalf("run = %v", err)
	}
	fields := map[string]string{}
	for line := range strings.Lines(out.String()) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		fields[name] = value
	}
	for _, name := range []string{"tenant_id", "user_id", "client_id", "client_secret"} {
		if fields[name] == "" {
			t.Errorf("a saída não traz %s: %q", name, out.String())
		}
	}

	if err := run(t.Context(), slog.New(slog.DiscardHandler), &bytes.Buffer{}, env(values), bootstrapArgs); !errors.Is(err, application.ErrAlreadyBootstrapped) {
		t.Errorf("segundo bootstrap = %v, quer ErrAlreadyBootstrapped", err)
	}
}

func TestRunRejectsBadUsageAndConfig(t *testing.T) {
	t.Parallel()

	values := bootstrapEnv("postgres://ninguem")
	tests := []struct {
		name   string
		args   []string
		change func(map[string]string)
		want   string
	}{
		{"sem ação", nil, func(map[string]string) {}, "uso:"},
		{"ação desconhecida", []string{"reset"}, func(map[string]string) {}, "uso:"},
		{"sem e-mail", []string{"bootstrap", "-name", "Root"}, func(map[string]string) {}, "uso:"},
		{"sem senha", bootstrapArgs, func(v map[string]string) { delete(v, "ADMIN_PASSWORD") }, "ADMIN_PASSWORD"},
		{"sem banco", bootstrapArgs, func(v map[string]string) { delete(v, "DATABASE_URL") }, "DATABASE_URL"},
		{"sem chave mestra", bootstrapArgs, func(v map[string]string) { delete(v, "KEY_ENCRYPTION_KEY") }, "KEY_ENCRYPTION_KEY"},
	}
	for _, tt := range tests {
		v := map[string]string{}
		for key, value := range values {
			v[key] = value
		}
		tt.change(v)
		err := run(t.Context(), slog.New(slog.DiscardHandler), &bytes.Buffer{}, env(v), tt.args)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: run = %v, quer um erro com %q", tt.name, err, tt.want)
		}
	}
}
