package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	oauthapp "github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/migrations"
)

const billingAudience = "https://billing.acme.com"

// apiServer é o cmd/api inteiro sobre um banco de teste migrado, com o papel
// da aplicação.
type apiServer struct {
	t      *testing.T
	router http.Handler
	// adminToken é o token do client de automação do tenant de sistema, que
	// abre a administração.
	adminToken string
}

func newAPIServer(t *testing.T) *apiServer {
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

	pool, err := postgres.Open(t.Context(), postgres.Config{URL: postgrestest.AppURL(t, dbURL)})
	if err != nil {
		t.Fatalf("abrindo o pool da aplicação: %v", err)
	}
	t.Cleanup(pool.Close)
	cfg, err := loadConfig(env(map[string]string{"DATABASE_URL": dbURL}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	mods, err := modules(t.Context(), app.Deps{Logger: slog.New(slog.DiscardHandler), DB: pool}, cfg)
	if err != nil {
		t.Fatalf("modules: %v", err)
	}
	server := &apiServer{t: t, router: newRouter(pool, mods...)}
	root := bootstrapSystem(t, pool)
	server.adminToken = server.clientToken(oauthapp.DefaultAdminTenantSlug, root.ClientID, root.ClientSecret, oauthapp.DefaultAdminAudience)
	return server
}

// admin faz uma chamada JSON à administração, confere o status e devolve o
// corpo da resposta.
func (s *apiServer) admin(method, path string, body any, status int) map[string]any {
	s.t.Helper()
	var payload bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&payload).Encode(body); err != nil {
			s.t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, &payload)
	r.Header.Set("Authorization", "Bearer "+s.adminToken)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	if rec.Code != status {
		s.t.Fatalf("%s %s = %d %s, quer %d", method, path, rec.Code, rec.Body, status)
	}
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			s.t.Fatalf("%s %s respondeu algo que não é JSON: %v", method, path, err)
		}
	}
	return out
}

// tenantWithClient cria pela administração o tenant acme, a API de billing, um
// papel com invoices:read atribuído ao client portal e a primeira chave do
// tenant. Devolve o client_id e o segredo do portal.
func (s *apiServer) tenantWithClient() (string, string) {
	s.t.Helper()
	tenant := s.admin(http.MethodPost, "/admin/tenants", map[string]any{"slug": "acme", "name": "Acme"}, http.StatusCreated)
	base := "/admin/tenants/" + tenant["id"].(string)
	api := s.admin(http.MethodPost, base+"/access/apis", map[string]any{
		"audience": billingAudience, "name": "Billing", "permissions": []string{"invoices:read", "invoices:write"},
	}, http.StatusCreated)
	read := map[string]string{"api_id": api["id"].(string), "permission": "invoices:read"}
	write := map[string]string{"api_id": api["id"].(string), "permission": "invoices:write"}
	role := s.admin(http.MethodPost, base+"/access/roles", map[string]any{
		"name": "Leitura de faturas", "permissions": []any{read},
	}, http.StatusCreated)
	client := s.admin(http.MethodPost, base+"/clients", map[string]any{
		"name": "Portal", "type": "confidential", "grant_types": []string{"client_credentials"}, "redirect_uris": []string{},
		"allowed_scopes": []any{read, write}, "default_scopes": []any{read},
	}, http.StatusCreated)
	clientID := client["id"].(string)
	s.admin(http.MethodPut, base+"/access/roles/"+role["id"].(string)+"/subjects/client/"+clientID, nil, http.StatusNoContent)
	s.admin(http.MethodPost, base+"/keys", nil, http.StatusCreated)
	return clientID, client["client_secret"].(string)
}

func (s *apiServer) token(form url.Values, clientID, secret string) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/t/acme/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

// verifyRS256 confere a assinatura de compact com a chave do JWKS que o kid
// aponta, só com a stdlib, como uma API do tenant faria, e devolve os claims.
func (s *apiServer) verifyRS256(compact string) map[string]any {
	s.t.Helper()
	return s.verifySigned(compact, "at+jwt")
}

// verifySigned confere a assinatura de compact como verifyRS256, com o typ
// dado no cabeçalho.
func (s *apiServer) verifySigned(compact, typ string) map[string]any {
	s.t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		s.t.Fatalf("o token não é um JWS compacto: %q", compact)
	}
	var header struct{ Alg, Kid, Typ string }
	decodeSegment(s.t, parts[0], &header)
	if header.Alg != "RS256" || header.Typ != typ {
		s.t.Errorf("cabeçalho = %+v, quer RS256 e %s", header, typ)
	}

	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/t/acme/jwks.json", http.NoBody))
	var jwks struct{ Keys []struct{ Kid, N, E string } }
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil {
		s.t.Fatalf("JWKS = %s: %v", rec.Body, err)
	}
	for _, key := range jwks.Keys {
		if key.Kid != header.Kid {
			continue
		}
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(rawSegment(s.t, key.N)), E: int(new(big.Int).SetBytes(rawSegment(s.t, key.E)).Int64())}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], rawSegment(s.t, parts[2])); err != nil {
			s.t.Fatalf("a assinatura não confere com a chave %s do JWKS: %v", key.Kid, err)
		}
		var claims map[string]any
		decodeSegment(s.t, parts[1], &claims)
		return claims
	}
	s.t.Fatalf("o kid %q não está no JWKS %s", header.Kid, rec.Body)
	return nil
}

func rawSegment(t *testing.T, segment string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatalf("segmento %q fora do base64url: %v", segment, err)
	}
	return raw
}

func decodeSegment(t *testing.T, segment string, dst any) {
	t.Helper()
	if err := json.Unmarshal(rawSegment(t, segment), dst); err != nil {
		t.Fatalf("segmento %q não é JSON: %v", segment, err)
	}
}

// O primeiro token emitido de ponta a ponta: tudo criado pela administração, e
// o token validado só com o JWKS público.
func TestClientCredentialsIssuesATokenValidatedByTheJWKS(t *testing.T) {
	t.Parallel()

	server := newAPIServer(t)
	clientID, secret := server.tenantWithClient()

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"invoices:read invoices:write"}, "resource": {billingAudience}}
	rec := server.token(form, clientID, secret)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /token = %d %s, quer 200", rec.Code, rec.Body)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// O papel só dá invoices:read: o invoices:write pedido fica de fora.
	if out.TokenType != "Bearer" || out.ExpiresIn != 600 || out.Scope != "invoices:read" {
		t.Errorf("resposta = %+v, quer Bearer, 600 e invoices:read", out)
	}

	claims := server.verifyRS256(out.AccessToken)
	for name, want := range map[string]string{
		"iss": "https://auth.acme.com/t/acme", "sub": clientID, "client_id": clientID, "aud": billingAudience, "scope": "invoices:read",
	} {
		if claims[name] != want {
			t.Errorf("claim %s = %v, quer %s", name, claims[name], want)
		}
	}

	wrong := server.token(form, clientID, "segredo-errado")
	if wrong.Code != http.StatusUnauthorized || !strings.Contains(wrong.Body.String(), "invalid_client") {
		t.Errorf("POST /token com segredo errado = %d %s, quer 401 invalid_client", wrong.Code, wrong.Body)
	}
	form.Set("resource", "https://payments.acme.com")
	unknown := server.token(form, clientID, secret)
	if unknown.Code != http.StatusBadRequest || !strings.Contains(unknown.Body.String(), "invalid_target") {
		t.Errorf("POST /token para outra API = %d %s, quer 400 invalid_target", unknown.Code, unknown.Body)
	}
}
