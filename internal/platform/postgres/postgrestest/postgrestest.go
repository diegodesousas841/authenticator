// Package postgrestest cria bancos descartáveis para os testes de integração,
// no Postgres do compose. MIGRATE_DATABASE_URL é o papel dono, que cria os
// bancos e as tabelas; DATABASE_URL é o papel da aplicação, sujeito ao
// Row-Level Security (veja docs/adr/0005-multitenancy-rls.md).
package postgrestest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	nameRandomBytes = 8
	cleanupTimeout  = 10 * time.Second
)

// URL cria um banco vazio e devolve a URL dele. Cada chamada tem o próprio
// banco, então testes paralelos e em ordem aleatória não se enxergam. O banco
// é apagado ao fim do teste. A URL usa o papel dono; para conectar como a
// aplicação, passe-a a AppURL. Sem MIGRATE_DATABASE_URL, o teste é pulado.
func URL(t testing.TB) string {
	t.Helper()

	base, parsed := envURL(t, "MIGRATE_DATABASE_URL")

	name := "test_" + randomSuffix(t)
	exec(t.Context(), t, base, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize())
	t.Cleanup(func() {
		// t.Context() já foi cancelado quando o Cleanup roda.
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		exec(ctx, t, base, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	})

	parsed.Path = "/" + name
	return parsed.String()
}

// AppURL devolve dbURL com as credenciais do papel da aplicação, lidas de
// DATABASE_URL. Sem DATABASE_URL, o teste é pulado.
func AppURL(t testing.TB, dbURL string) string {
	t.Helper()

	_, app := envURL(t, "DATABASE_URL")
	parsed, err := url.Parse(dbURL)
	if err != nil {
		t.Fatalf("URL do banco de teste inválida: %v", err)
	}
	parsed.User = app.User
	return parsed.String()
}

func envURL(t testing.TB, name string) (string, *url.URL) {
	t.Helper()

	raw := os.Getenv(name)
	if raw == "" {
		t.Skip(name + " vazio: o teste precisa do postgres do compose")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("%s precisa estar no formato de URL: %v", name, err)
	}
	return raw, parsed
}

func randomSuffix(t testing.TB) string {
	t.Helper()

	b := make([]byte, nameRandomBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("gerando nome do banco de teste: %v", err)
	}
	return hex.EncodeToString(b)
}

// exec roda uma instrução avulsa, numa conexão própria: CREATE e DROP DATABASE
// não podem rodar dentro de transação nem no banco que estão apagando.
func exec(ctx context.Context, t testing.TB, dbURL, sql string) {
	t.Helper()

	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatalf("conectando ao postgres: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	if _, err := conn.Exec(ctx, sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}
