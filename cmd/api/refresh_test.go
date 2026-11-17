package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// post faz um POST de formulário a path, com o Basic se basicID vier.
func (s *apiServer) post(path string, form url.Values, basicID, basicSecret string) *httptest.ResponseRecorder {
	s.t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		r.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	return rec
}

// decode lê o corpo JSON de rec, que precisa ter o status.
func decode(t *testing.T, rec *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("resposta = %d %s, quer %d", rec.Code, rec.Body, status)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// codeFor leva ana pelo /authorize, pelo login e pelo consentimento, ou só pelo
// /authorize se o navegador já tem sessão e consentimento, e devolve o código.
func (s *apiServer) codeFor(nav *browser, clientID string) string {
	s.t.Helper()
	location := nav.visit(authorizeURL(clientID))
	if challenge := location.Query().Get("login_challenge"); challenge != "" {
		accepted := s.frontend(http.MethodPost, "/t/acme/login-requests/"+challenge, `{"email":"ana@acme.com","password":"`+anaPassword+`"}`)
		location = nav.visit(accepted["redirect_to"].(string))
	}
	if challenge := location.Query().Get("consent_challenge"); challenge != "" {
		approved := s.frontend(http.MethodPost, "/t/acme/consent-requests/"+challenge, `{"accept":true}`)
		location = nav.visit(approved["redirect_to"].(string))
	}
	return expectAt(s.t, location, spaCallback).Get("code")
}

func (s *apiServer) refresh(clientID, refreshToken string) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.post("/t/acme/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {clientID}}, "", "")
}

// O ciclo do refresh de ponta a ponta: a troca do código abre a família, cada
// refresh gira, o reuso revoga a família, o /revoke a apaga e o /introspect
// descreve os tokens a um client confidential.
func TestRefreshRotatesDetectsReuseAndRevokes(t *testing.T) {
	t.Parallel()

	server := newAPIServer(t)
	userID, clientID, base := server.tenantWithUser()
	gateway := server.admin(http.MethodPost, base+"/clients", map[string]any{
		"name": "Gateway", "type": "confidential", "grant_types": []string{"client_credentials"}, "redirect_uris": []string{},
		"allowed_scopes": []any{}, "default_scopes": []any{},
	}, http.StatusCreated)
	gatewayID, gatewaySecret := gateway["id"].(string), gateway["client_secret"].(string)
	nav := &browser{server: server, cookies: map[string]string{}}

	first := decode(t, server.redeem(clientID, server.codeFor(nav, clientID)), http.StatusOK)
	firstRefresh, _ := first["refresh_token"].(string)
	if firstRefresh == "" {
		t.Fatalf("a troca do código não trouxe refresh: %v", first)
	}

	second := decode(t, server.refresh(clientID, firstRefresh), http.StatusOK)
	claims := server.verifyRS256(second["access_token"].(string))
	if claims["sub"] != userID || claims["client_id"] != clientID || claims["scope"] != "invoices:read" || second["refresh_token"] == firstRefresh {
		t.Errorf("refresh = %v, claims %v", second, claims)
	}

	introspected := decode(t, server.post("/t/acme/introspect", url.Values{"token": {second["access_token"].(string)}}, gatewayID, gatewaySecret), http.StatusOK)
	if introspected["active"] != true || introspected["sub"] != userID || introspected["aud"] != billingAudience {
		t.Errorf("introspecção do access token = %v", introspected)
	}
	// O refresh é da SPA: para o gateway, ele não está ativo.
	if other := decode(t, server.post("/t/acme/introspect", url.Values{"token": {second["refresh_token"].(string)}}, gatewayID, gatewaySecret), http.StatusOK); other["active"] != false {
		t.Errorf("introspecção do refresh de outro client = %v", other)
	}

	// O primeiro refresh já foi usado: o reuso revoga a família, e o segundo
	// para de servir.
	if reused := server.refresh(clientID, firstRefresh); reused.Code != http.StatusBadRequest || !strings.Contains(reused.Body.String(), "invalid_grant") {
		t.Errorf("reuso = %d %s, quer invalid_grant", reused.Code, reused.Body)
	}
	if revoked := server.refresh(clientID, second["refresh_token"].(string)); revoked.Code != http.StatusBadRequest {
		t.Errorf("o refresh serviu depois do reuso: %d %s", revoked.Code, revoked.Body)
	}

	third := decode(t, server.redeem(clientID, server.codeFor(nav, clientID)), http.StatusOK)
	if rec := server.post("/t/acme/revoke", url.Values{"token": {third["refresh_token"].(string)}, "client_id": {clientID}}, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("POST /revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := server.refresh(clientID, third["refresh_token"].(string)); rec.Code != http.StatusBadRequest {
		t.Errorf("o refresh serviu depois do /revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := server.post("/t/acme/revoke", url.Values{"token": {third["access_token"].(string)}, "client_id": {clientID}}, "", ""); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "unsupported_token_type") {
		t.Errorf("revogar o access token = %d %s, quer unsupported_token_type", rec.Code, rec.Body)
	}
}
