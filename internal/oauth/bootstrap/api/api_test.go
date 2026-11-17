package api_test

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/bootstrap/api"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

var masterKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

// required são as variáveis sem padrão.
func required(extra map[string]string) func(string) string {
	values := map[string]string{
		"ISSUER_BASE_URL": "https://auth.acme.com", "KEY_ENCRYPTION_KEY": masterKey,
		"LOGIN_UI_URL": "https://login.acme.com/login", "CONSENT_UI_URL": "https://login.acme.com/consent",
	}
	for k, v := range extra {
		values[k] = v
	}
	return env(values)
}

func TestLoadConfigUsesDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := api.LoadConfig(required(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ActivationDelay != 24*time.Hour || cfg.RetentionPeriod != time.Hour {
		t.Errorf("LoadConfig = ativação %s e retenção %s, quer 24h e 1h", cfg.ActivationDelay, cfg.RetentionPeriod)
	}
	if cfg.IssuerBase.ForTenant("acme").String() != "https://auth.acme.com/t/acme" {
		t.Errorf("issuer = %s, quer https://auth.acme.com/t/acme", cfg.IssuerBase.ForTenant("acme"))
	}
}

func TestLoadConfigReadsEnvironment(t *testing.T) {
	t.Parallel()

	cfg, err := api.LoadConfig(required(map[string]string{
		"SIGNING_KEY_ACTIVATION_DELAY": "48h",
		"SIGNING_KEY_RETENTION":        "2h",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ActivationDelay != 48*time.Hour || cfg.RetentionPeriod != 2*time.Hour {
		t.Errorf("LoadConfig = ativação %s e retenção %s, quer 48h e 2h", cfg.ActivationDelay, cfg.RetentionPeriod)
	}
}

func TestLoadConfigRejectsMissingOrInvalidValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		getenv  func(string) string
		mention string
	}{
		{"sem base do issuer", env(map[string]string{"KEY_ENCRYPTION_KEY": masterKey}), "ISSUER_BASE_URL"},
		{"base do issuer em http", required(map[string]string{"ISSUER_BASE_URL": "http://auth.acme.com"}), "ISSUER_BASE_URL"},
		{"sem chave mestra", env(map[string]string{"ISSUER_BASE_URL": "https://auth.acme.com"}), "KEY_ENCRYPTION_KEY"},
		{"chave mestra fora de base64", required(map[string]string{"KEY_ENCRYPTION_KEY": "não é base64"}), "KEY_ENCRYPTION_KEY"},
		{"chave mestra curta", required(map[string]string{"KEY_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString([]byte("curta"))}), "KEY_ENCRYPTION_KEY"},
		{"prazo malformado", required(map[string]string{"SIGNING_KEY_ACTIVATION_DELAY": "um dia"}), "SIGNING_KEY_ACTIVATION_DELAY"},
		{"ativação dentro do cache do JWKS", required(map[string]string{"SIGNING_KEY_ACTIVATION_DELAY": "1m"}), "SIGNING_KEY_ACTIVATION_DELAY"},
		{"retenção menor que um token", required(map[string]string{"SIGNING_KEY_RETENTION": "5m"}), "SIGNING_KEY_RETENTION"},
	}
	for _, tt := range tests {
		_, err := api.LoadConfig(tt.getenv)
		if err == nil || !strings.Contains(err.Error(), tt.mention) {
			t.Errorf("%s: LoadConfig = %v, quer erro citando %s", tt.name, err, tt.mention)
		}
	}
}

func TestLoadConfigNeverPrintsTheMasterKey(t *testing.T) {
	t.Parallel()

	_, err := api.LoadConfig(required(map[string]string{"KEY_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString([]byte("segredo-curto"))}))
	if err == nil || strings.Contains(err.Error(), "segredo-curto") || strings.Contains(err.Error(), "c2VncmVkby1jdXJ0bw") {
		t.Errorf("LoadConfig = %v, quer erro sem a chave mestra", err)
	}
}

func modules(t *testing.T) []httpserver.Module {
	t.Helper()
	cfg, err := api.LoadConfig(required(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return api.Modules(app.Deps{Logger: slog.New(slog.DiscardHandler)}, cfg, api.Contexts{})
}

func TestModulesMountAdminAndIssuerRoutes(t *testing.T) {
	t.Parallel()

	var prefixes []string
	for _, m := range modules(t) {
		prefixes = append(prefixes, m.Prefix)
	}
	if strings.Join(prefixes, " ") != "/admin/tenants/{tenantID}/keys /t/{slug}" {
		t.Errorf("prefixos = %v, quer as chaves do admin e o issuer", prefixes)
	}
}

// O ID de tenant malformado é recusado antes do banco, então a requisição
// confirma que as rotas de administração estão ligadas. As do issuer precisam
// do contexto tenant e são cobertas pelo teste do cmd/api.
func TestModulesServeKeyRoutes(t *testing.T) {
	t.Parallel()

	admin := modules(t)[0]
	rec := httptest.NewRecorder()
	admin.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", http.NoBody))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "tenant_not_found") {
		t.Errorf("POST / = %d %s, quer 404 tenant_not_found", rec.Code, rec.Body)
	}
}

func TestLoadConfigReadsTheFrontendPages(t *testing.T) {
	t.Parallel()

	cfg, err := api.LoadConfig(required(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Frontend.Login.String() != "https://login.acme.com/login" || cfg.Frontend.Consent.String() != "https://login.acme.com/consent" {
		t.Errorf("Frontend = %v e %v", cfg.Frontend.Login, cfg.Frontend.Consent)
	}
	for _, raw := range []string{"", "login.acme.com", "http://login.acme.com/login", "https://login.acme.com/login#x", "https://u@login.acme.com"} {
		for _, name := range []string{"LOGIN_UI_URL", "CONSENT_UI_URL"} {
			if _, err := api.LoadConfig(required(map[string]string{name: raw})); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("LoadConfig com %s=%q = %v, quer erro citando a variável", name, raw, err)
			}
		}
	}
	if _, err := api.LoadConfig(required(map[string]string{"LOGIN_UI_URL": "http://localhost:3000/login"})); err != nil {
		t.Errorf("LoadConfig com http no loopback = %v", err)
	}
}
