package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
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

// As rotas de usuário e de client ficam sob o prefixo das de tenant: cada
// requisição tem de chegar ao módulo certo. Os corpos são recusados antes do
// banco.
func TestModulesServeTenantUserAndClientRoutesTogether(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(env(map[string]string{"DATABASE_URL": testDatabaseURL}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	mods, err := modules(t.Context(), app.Deps{Logger: slog.New(slog.DiscardHandler)}, cfg)
	if err != nil {
		t.Fatalf("modules: %v", err)
	}
	router := newRouter(pingFunc(failingPing), mods...)

	tests := []struct{ target, body string }{
		// Só a rota de usuários recusa slug como campo desconhecido; a de
		// tenants nem tem POST nesse caminho.
		{"/admin/tenants/7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02/users", `{"slug":"acme"}`},
		// Só a rota de clients recusa email; a de usuários o aceitaria.
		{"/admin/tenants/7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02/clients", `{"email":"ana@acme.com"}`},
		{"/admin/tenants", "{"},
		{"/admin/tenants/7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02/access/apis", "{"},
		{"/admin/tenants/7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02/access/roles", "{"},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tt.target, strings.NewReader(tt.body)))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_json") {
			t.Errorf("POST %s = %d %s, quer 400 invalid_json", tt.target, rec.Code, rec.Body)
		}
	}
}

func TestLoadConfigRejectsInvalidIdentityConfig(t *testing.T) {
	t.Parallel()

	_, err := loadConfig(env(map[string]string{"DATABASE_URL": testDatabaseURL, "ARGON2_ITERATIONS": "duas"}))
	if err == nil || !strings.Contains(err.Error(), "ARGON2_ITERATIONS") {
		t.Errorf("loadConfig = %v, quer erro citando ARGON2_ITERATIONS", err)
	}
}

const testDatabaseURL = "postgres://postgres:5432/app"

// pingFunc é um httpserver.Pinger feito de uma função, no lugar do pool.
type pingFunc func(context.Context) error

func (f pingFunc) Ping(ctx context.Context) error { return f(ctx) }

func failingPing(context.Context) error { return errors.New("conexão recusada") }

// testKeyEncryptionKey é uma chave mestra de teste, 32 bytes em base64.
const testKeyEncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

// env devolve values, com a base do issuer e a chave mestra de oauth quando
// values não as traz: são obrigatórias, mas só os testes de oauth as variam.
func env(values map[string]string) func(string) string {
	defaults := map[string]string{
		"ISSUER_BASE_URL": "https://auth.acme.com", "KEY_ENCRYPTION_KEY": testKeyEncryptionKey,
		"LOGIN_UI_URL": "https://login.acme.com/login", "CONSENT_UI_URL": "https://login.acme.com/consent",
	}
	return func(key string) string {
		if value, ok := values[key]; ok {
			return value
		}
		return defaults[key]
	}
}

func TestLoadConfigRequiresOAuthConfig(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"ISSUER_BASE_URL", "KEY_ENCRYPTION_KEY", "LOGIN_UI_URL", "CONSENT_UI_URL"} {
		_, err := loadConfig(env(map[string]string{"DATABASE_URL": testDatabaseURL, name: ""}))
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("loadConfig sem %s = %v, quer erro citando a variável", name, err)
		}
	}
}

// As rotas de oauth recusam o tenant antes do banco: o ID malformado na
// administração, e o slug inválido no issuer, que o contexto tenant recusa.
func TestModulesServeOAuthRoutes(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(env(map[string]string{"DATABASE_URL": testDatabaseURL}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	mods, err := modules(t.Context(), app.Deps{Logger: slog.New(slog.DiscardHandler)}, cfg)
	if err != nil {
		t.Fatalf("modules: %v", err)
	}
	router := newRouter(pingFunc(failingPing), mods...)

	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/admin/tenants/acme/keys", http.NoBody),
		httptest.NewRequest(http.MethodGet, "/admin/tenants/acme/keys", http.NoBody),
		httptest.NewRequest(http.MethodGet, "/t/A/jwks.json", http.NoBody),
		httptest.NewRequest(http.MethodGet, "/t/A/.well-known/openid-configuration", http.NoBody),
		tokenRequest(),
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "tenant_not_found") {
			t.Errorf("%s %s = %d %s, quer 404 tenant_not_found", req.Method, req.URL, rec.Code, rec.Body)
		}
	}
}

// tokenRequest é um pedido de client_credentials bem formado ao issuer do slug
// inválido A, para chegar ao caso de uso.
func tokenRequest() *http.Request {
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {"https://billing.acme.com"}}
	req := httptest.NewRequest(http.MethodPost, "/t/A/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("portal", "segredo")
	return req
}
