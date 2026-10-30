package migrate_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres/migrate"
)

func TestCreateNumbersFirstMigration(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path, err := migrate.Create(dir, "cria_pedidos")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if want := filepath.Join(dir, "00001_cria_pedidos.sql"); path != want {
		t.Errorf("Create = %s, quer %s", path, want)
	}
	content, err := os.ReadFile(path) //nolint:gosec // caminho devolvido por Create, dentro do TempDir do teste
	if err != nil {
		t.Fatalf("lendo migração criada: %v", err)
	}
	for _, section := range []string{"-- +goose Up", "-- +goose Down"} {
		if !strings.Contains(string(content), section) {
			t.Errorf("migração criada sem a seção %q:\n%s", section, content)
		}
	}
}

func TestCreateFollowsHighestVersion(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, name := range []string{"00001_a.sql", "00003_b.sql", "README.md"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatalf("criando %s: %v", name, err)
		}
	}

	path, err := migrate.Create(dir, "c")
	if err != nil || filepath.Base(path) != "00004_c.sql" {
		t.Errorf("Create = %s, %v; quer 00004_c.sql", filepath.Base(path), err)
	}
}

func TestCreateRejectsInvalidName(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, name := range []string{"", "Cria Pedidos", "../fora", "cria-pedidos"} {
		if _, err := migrate.Create(dir, name); err == nil {
			t.Errorf("Create(%q) deveria falhar", name)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("diretório = %d arquivos, %v; quer vazio", len(entries), err)
	}
}

func TestCreatedMigrationIsApplied(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if _, err := migrate.Create(dir, "vazia"); err != nil {
		t.Fatalf("Create: %v", err)
	}

	m := newMigrator(t, openPool(t), os.DirFS(dir), migrate.Config{})
	if applied, err := m.Up(t.Context()); err != nil || !slices.Equal(applied, []int64{1}) {
		t.Errorf("Up = %v, %v; quer [1]", applied, err)
	}
	if _, err := m.Down(t.Context()); err != nil {
		t.Errorf("Down: %v", err)
	}
}
