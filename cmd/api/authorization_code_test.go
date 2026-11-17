package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	spaCallback   = "https://app.acme.com/cb"
	loginPage     = "https://login.acme.com/login"
	consentPage   = "https://login.acme.com/consent"
	anaPassword   = "senha-longa-da-ana" //nolint:gosec // G101: senha falsa, só do teste
	pkceVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	pkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// browser guarda os cookies que o authenticator grava, como um navegador.
type browser struct {
	server  *apiServer
	cookies map[string]string
}

// visit faz um GET de navegador a target, uma URL do authenticator, e devolve
// o Location do 302.
func (b *browser) visit(target string) *url.URL {
	b.server.t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		b.server.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, u.RequestURI(), http.NoBody)
	for name, value := range b.cookies {
		r.Header.Add("Cookie", name+"="+value)
	}
	rec := httptest.NewRecorder()
	b.server.router.ServeHTTP(rec, r)
	if rec.Code != http.StatusFound {
		b.server.t.Fatalf("GET %s = %d %s, quer 302", target, rec.Code, rec.Body)
	}
	for _, cookie := range rec.Result().Cookies() {
		b.cookies[cookie.Name] = cookie.Value
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		b.server.t.Fatal(err)
	}
	return location
}

// frontend faz uma chamada da SPA à API JSON, sem cookies, e devolve o corpo.
func (s *apiServer) frontend(method, path, body string) map[string]any {
	s.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Origin", "https://login.acme.com")
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "https://login.acme.com" {
		s.t.Fatalf("%s %s = %d %s, quer 200 com CORS", method, path, rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// tenantWithUser cria pela administração o tenant acme, a API de billing, um
// papel com invoices:read atribuído a ana, a SPA public, com refresh, e a
// primeira chave. Devolve o ID de ana, o client_id da SPA e o caminho do
// tenant na administração.
func (s *apiServer) tenantWithUser() (string, string, string) {
	s.t.Helper()
	tenant := s.admin(http.MethodPost, "/admin/tenants", map[string]any{"slug": "acme", "name": "Acme"}, http.StatusCreated)
	base := "/admin/tenants/" + tenant["id"].(string)
	api := s.admin(http.MethodPost, base+"/access/apis", map[string]any{
		"audience": billingAudience, "name": "Billing", "permissions": []string{"invoices:read", "invoices:write"},
	}, http.StatusCreated)
	read := map[string]string{"api_id": api["id"].(string), "permission": "invoices:read"}
	write := map[string]string{"api_id": api["id"].(string), "permission": "invoices:write"}
	role := s.admin(http.MethodPost, base+"/access/roles", map[string]any{"name": "Leitura de faturas", "permissions": []any{read}}, http.StatusCreated)
	user := s.admin(http.MethodPost, base+"/users", map[string]any{"email": "ana@acme.com", "name": "Ana", "password": anaPassword}, http.StatusCreated)
	client := s.admin(http.MethodPost, base+"/clients", map[string]any{
		"name": "SPA", "type": "public", "grant_types": []string{"authorization_code", "refresh_token"}, "redirect_uris": []string{spaCallback},
		"allowed_scopes": []any{read, write}, "default_scopes": []any{read},
	}, http.StatusCreated)
	userID, clientID := user["id"].(string), client["id"].(string)
	s.admin(http.MethodPut, base+"/access/roles/"+role["id"].(string)+"/subjects/user/"+userID, nil, http.StatusNoContent)
	s.admin(http.MethodPost, base+"/keys", nil, http.StatusCreated)
	return userID, clientID, base
}

func authorizeURL(clientID string) string {
	return "/t/acme/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {spaCallback}, "scope": {"invoices:read invoices:write"},
		"state": {"xyz"}, "code_challenge": {pkceChallenge}, "code_challenge_method": {"S256"}, "resource": {billingAudience},
	}.Encode()
}

// expectAt confere que location aponta para page e devolve a query.
func expectAt(t *testing.T, location *url.URL, page string) url.Values {
	t.Helper()
	if got := location.Scheme + "://" + location.Host + location.Path; got != page {
		t.Fatalf("redirecionou para %s, quer %s", location, page)
	}
	return location.Query()
}

func (s *apiServer) redeem(clientID, code string) *httptest.ResponseRecorder {
	s.t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {spaCallback},
		"code_verifier": {pkceVerifier}, "client_id": {clientID},
	}
	r := httptest.NewRequest(http.MethodPost, "/t/acme/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	return rec
}

// O fluxo inteiro de um usuário pelo navegador: /authorize, login e
// consentimento no frontend, código e token, validado só com o JWKS.
func TestAuthorizationCodeLogsInAndIssuesTheUsersToken(t *testing.T) {
	t.Parallel()

	server := newAPIServer(t)
	userID, clientID, _ := server.tenantWithUser()
	nav := &browser{server: server, cookies: map[string]string{}}

	login := expectAt(t, nav.visit(authorizeURL(clientID)), loginPage)
	challenge := login.Get("login_challenge")
	if shown := server.frontend(http.MethodGet, "/t/acme/login-requests/"+challenge, ""); shown["client_name"] != "SPA" {
		t.Errorf("pedido de login = %v", shown)
	}
	accepted := server.frontend(http.MethodPost, "/t/acme/login-requests/"+challenge, `{"email":"ana@acme.com","password":"`+anaPassword+`"}`)

	consent := expectAt(t, nav.visit(accepted["redirect_to"].(string)), consentPage)
	if nav.cookies["authenticator_session"] == "" {
		t.Error("a volta do login não gravou a sessão")
	}
	challenge = consent.Get("consent_challenge")
	// O papel só dá invoices:read: o invoices:write pedido fica de fora.
	if shown := server.frontend(http.MethodGet, "/t/acme/consent-requests/"+challenge, ""); len(shown["scope"].([]any)) != 1 {
		t.Errorf("pedido de consentimento = %v, quer só invoices:read", shown)
	}
	approved := server.frontend(http.MethodPost, "/t/acme/consent-requests/"+challenge, `{"accept":true}`)

	back := expectAt(t, nav.visit(approved["redirect_to"].(string)), spaCallback)
	if back.Get("state") != "xyz" || back.Get("iss") != "https://auth.acme.com/t/acme" {
		t.Errorf("volta ao client = %v", back)
	}
	rec := server.redeem(clientID, back.Get("code"))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /token = %d %s", rec.Code, rec.Body)
	}
	var token struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil {
		t.Fatal(err)
	}
	claims := server.verifyRS256(token.AccessToken)
	for name, want := range map[string]string{"sub": userID, "client_id": clientID, "aud": billingAudience, "scope": "invoices:read"} {
		if claims[name] != want {
			t.Errorf("claim %s = %v, quer %s", name, claims[name], want)
		}
	}

	if reused := server.redeem(clientID, back.Get("code")); reused.Code != http.StatusBadRequest || !strings.Contains(reused.Body.String(), "invalid_grant") {
		t.Errorf("o código serviu duas vezes: %d %s", reused.Code, reused.Body)
	}

	// Com a sessão e o consentimento lembrado, o próximo /authorize volta
	// direto ao client com um código novo.
	again := expectAt(t, nav.visit(authorizeURL(clientID)), spaCallback)
	if again.Get("code") == "" || again.Get("code") == back.Get("code") {
		t.Errorf("segundo /authorize = %v, quer um código novo sem login nem consentimento", again)
	}
}
