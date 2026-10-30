package postgres_test

import (
	"net"
	"testing"
	"time"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres"
	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres/postgrestest"
)

// waitTimeout limita as esperas dos testes, para que um defeito no prazo de
// conexão falhe o teste em vez de travá-lo.
const waitTimeout = 5 * time.Second

func TestOpenConnectsToDatabase(t *testing.T) {
	t.Parallel()

	// O tipo explícito garante que quem recebe o pool o nomeia sem importar o pgx.
	var pool *postgres.Pool
	pool, err := postgres.Open(t.Context(), postgres.Config{URL: postgrestest.URL(t)})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer pool.Close()

	var one int
	if err := pool.QueryRow(t.Context(), "select 1").Scan(&one); err != nil || one != 1 {
		t.Errorf("select 1 = %d, %v; quer 1", one, err)
	}
}

func TestOpenRejectsInvalidURL(t *testing.T) {
	t.Parallel()

	if pool, err := postgres.Open(t.Context(), postgres.Config{URL: "postgres://%zz"}); err == nil {
		pool.Close()
		t.Error("Open com URL inválida deveria falhar")
	}
}

func TestOpenGivesUpAfterConnectTimeout(t *testing.T) {
	t.Parallel()

	// Aceita a conexão TCP e nunca responde ao handshake do Postgres.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	cfg := postgres.Config{
		URL:            "postgres://app:app@" + ln.Addr().String() + "/app?sslmode=disable",
		ConnectTimeout: 50 * time.Millisecond,
	}
	start := time.Now()
	pool, err := postgres.Open(t.Context(), cfg)
	if err == nil {
		pool.Close()
		t.Fatal("Open num servidor mudo deveria falhar")
	}
	if elapsed := time.Since(start); elapsed > waitTimeout {
		t.Errorf("Open levou %v, quer menos de %v", elapsed, waitTimeout)
	}
}
