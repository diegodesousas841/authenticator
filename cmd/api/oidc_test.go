package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// oidcAuthorizeURL é um login do OIDC sem resource, como um client de OIDC
// comum o faz.
func oidcAuthorizeURL(clientID string) string {
	return "/t/acme/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {spaCallback}, "scope": {"openid profile email"},
		"state": {"xyz"}, "nonce": {"n-0S6"}, "code_challenge": {pkceChallenge}, "code_challenge_method": {"S256"},
	}.Encode()
}

func (s *apiServer) userinfo(accessToken string) *httptest.ResponseRecorder {
	s.t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/t/acme/userinfo", http.NoBody)
	r.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, r)
	return rec
}

// O login do OIDC de ponta a ponta: sem resource, o código traz o id_token,
// validado só pelo JWKS, e o access token do issuer abre o /userinfo.
func TestOpenIDConnectLogsInAndAnswersTheUserInfo(t *testing.T) {
	t.Parallel()

	server := newAPIServer(t)
	userID, clientID, _ := server.tenantWithUser()
	nav := &browser{server: server, cookies: map[string]string{}}

	login := expectAt(t, nav.visit(oidcAuthorizeURL(clientID)), loginPage)
	accepted := server.frontend(http.MethodPost, "/t/acme/login-requests/"+login.Get("login_challenge"),
		`{"email":"ana@acme.com","password":"`+anaPassword+`"}`)
	consent := expectAt(t, nav.visit(accepted["redirect_to"].(string)), consentPage)
	shown := server.frontend(http.MethodGet, "/t/acme/consent-requests/"+consent.Get("consent_challenge"), "")
	if shown["audience"] != "https://auth.acme.com/t/acme" || len(shown["scope"].([]any)) != 3 {
		t.Errorf("pedido de consentimento = %v, quer o issuer e os três scopes do OIDC", shown)
	}
	approved := server.frontend(http.MethodPost, "/t/acme/consent-requests/"+consent.Get("consent_challenge"), `{"accept":true}`)
	back := expectAt(t, nav.visit(approved["redirect_to"].(string)), spaCallback)

	tokens := decode(t, server.redeem(clientID, back.Get("code")), http.StatusOK)
	if tokens["scope"] != "email openid profile" {
		t.Errorf("scope = %v", tokens["scope"])
	}
	idToken := server.verifySigned(tokens["id_token"].(string), "JWT")
	for name, want := range map[string]string{"iss": "https://auth.acme.com/t/acme", "sub": userID, "aud": clientID, "nonce": "n-0S6"} {
		if idToken[name] != want {
			t.Errorf("id_token: claim %s = %v, quer %s", name, idToken[name], want)
		}
	}
	if _, ok := idToken["auth_time"].(float64); !ok {
		t.Errorf("id_token sem auth_time: %v", idToken)
	}
	if aud := server.verifyRS256(tokens["access_token"].(string))["aud"]; aud != "https://auth.acme.com/t/acme" {
		t.Errorf("aud do access token = %v, quer o issuer", aud)
	}

	info := decode(t, server.userinfo(tokens["access_token"].(string)), http.StatusOK)
	if info["sub"] != userID || info["name"] != "Ana" || info["email"] != "ana@acme.com" || info["email_verified"] != false {
		t.Errorf("userinfo = %v", info)
	}

	// O refresh de uma família com openid traz um id_token novo, sem nonce.
	refreshed := decode(t, server.refresh(clientID, tokens["refresh_token"].(string)), http.StatusOK)
	if again := server.verifySigned(refreshed["id_token"].(string), "JWT"); again["sub"] != userID || again["nonce"] != nil {
		t.Errorf("id_token do refresh = %v", again)
	}

	discovery := httptest.NewRecorder()
	server.router.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/t/acme/.well-known/openid-configuration", http.NoBody))
	if config := decode(t, discovery, http.StatusOK); config["userinfo_endpoint"] != "https://auth.acme.com/t/acme/userinfo" {
		t.Errorf("discovery = %v", config)
	}
}
