package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/httpserver"
)

func TestLoadConfigUsesDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(env(map[string]string{"DATABASE_URL": testDatabaseURL}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Addr != ":8080" || cfg.ShutdownTimeout != 10*time.Second || cfg.DatabaseURL != testDatabaseURL {
		t.Errorf("loadConfig() = %+v, quer :8080, 10s e a URL do banco", cfg)
	}
}

func TestLoadConfigReadsEnvironment(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(env(map[string]string{
		"HTTP_ADDR":             "127.0.0.1:9000",
		"HTTP_SHUTDOWN_TIMEOUT": "3s",
		"DATABASE_URL":          testDatabaseURL,
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Addr != "127.0.0.1:9000" || cfg.ShutdownTimeout != 3*time.Second {
		t.Errorf("loadConfig() = %+v, quer 127.0.0.1:9000 e 3s", cfg)
	}
}

func TestLoadConfigRejectsInvalidShutdownTimeout(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"dez", "0s", "-1s"} {
		getenv := env(map[string]string{"HTTP_SHUTDOWN_TIMEOUT": value, "DATABASE_URL": testDatabaseURL})
		if _, err := loadConfig(getenv); err == nil {
			t.Errorf("HTTP_SHUTDOWN_TIMEOUT=%q deveria ser rejeitado", value)
		}
	}
}

func TestLoadConfigRequiresDatabaseURL(t *testing.T) {
	t.Parallel()

	if _, err := loadConfig(env(nil)); err == nil {
		t.Error("loadConfig sem DATABASE_URL deveria falhar")
	}
}

func TestRouterServesHealth(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	newRouter(pingFunc(failingPing)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", http.NoBody))

	if rec.Code != http.StatusOK {
		t.Errorf("GET /healthz com o banco fora = %d, quer 200", rec.Code)
	}
}

func TestRouterServesReady(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ping pingFunc
		want int
	}{
		{"banco responde", func(context.Context) error { return nil }, http.StatusOK},
		{"banco fora", failingPing, http.StatusServiceUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			newRouter(tt.ping).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", http.NoBody))

			if rec.Code != tt.want {
				t.Errorf("GET /readyz = %d, quer %d", rec.Code, tt.want)
			}
		})
	}
}

func TestRouterMountsModules(t *testing.T) {
	t.Parallel()

	fake := httpserver.Module{Prefix: "/fake", Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})}
	rec := httptest.NewRecorder()
	newRouter(pingFunc(failingPing), fake).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fake/42", http.NoBody))

	if rec.Code != http.StatusTeapot {
		t.Errorf("GET /fake/42 = %d, quer o handler do módulo (418)", rec.Code)
	}
}

const testDatabaseURL = "postgres://postgres:5432/app"

// pingFunc é um httpserver.Pinger feito de uma função, no lugar do pool.
type pingFunc func(context.Context) error

func (f pingFunc) Ping(ctx context.Context) error { return f(ctx) }

func failingPing(context.Context) error { return errors.New("conexão recusada") }

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}
