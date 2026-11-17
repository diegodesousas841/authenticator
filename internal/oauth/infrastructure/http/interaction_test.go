package http_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const frontendOrigin = "https://login.acme.com"

// fakeInteractions responde out ou err em cada caso de uso e guarda os
// pedidos.
type fakeInteractions struct {
	err      error
	login    application.AcceptLoginInput
	consent  application.AnswerConsentInput
	asked    application.ChallengeInput
	resumeTo application.ResumeOutput
}

func (f *fakeInteractions) LoginRequest(_ context.Context, in application.ChallengeInput) (application.LoginRequestOutput, error) {
	f.asked = in
	return application.LoginRequestOutput{ClientID: "spa", ClientName: "SPA"}, f.err
}

func (f *fakeInteractions) AcceptLogin(_ context.Context, in application.AcceptLoginInput) (application.ResumeOutput, error) {
	f.login = in
	return f.resumeTo, f.err
}

func (f *fakeInteractions) ConsentRequest(_ context.Context, in application.ChallengeInput) (application.ConsentRequestOutput, error) {
	f.asked = in
	return application.ConsentRequestOutput{ClientID: "spa", ClientName: "SPA", Audience: "https://billing.acme.com", Scope: []string{"invoices:read"}}, f.err
}

func (f *fakeInteractions) AnswerConsent(_ context.Context, in application.AnswerConsentInput) (application.ResumeOutput, error) {
	f.consent = in
	return f.resumeTo, f.err
}

func newFakeInteractions() *fakeInteractions {
	return &fakeInteractions{resumeTo: application.ResumeOutput{Issuer: "https://auth.acme.com/t/acme", Verifier: "v-1"}}
}

// serveFrontend faz uma chamada da SPA, da origem origin, à API JSON.
func serveFrontend(t *testing.T, f *fakeInteractions, method, target, origin, body string) *httptest.ResponseRecorder {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.Interaction = f
	router := chi.NewRouter()
	router.Mount(oauthhttp.IssuerPrefix, oauthhttp.IssuerRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc), frontendOrigin))
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if method == http.MethodOptions {
		r.Header.Set("Access-Control-Request-Method", http.MethodPost)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, r)
	return rec
}

func TestLoginRequestShowsTheClientToTheFrontend(t *testing.T) {
	t.Parallel()

	f := newFakeInteractions()
	rec := serveFrontend(t, f, http.MethodGet, "/t/acme/login-requests/desafio", frontendOrigin, "")
	assertResponse(t, rec, http.StatusOK, `{"client_id":"spa","client_name":"SPA"}`)
	if f.asked != (application.ChallengeInput{Slug: "acme", Challenge: "desafio"}) {
		t.Errorf("pedido = %+v", f.asked)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != frontendOrigin || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Access-Control-Allow-Origin = %q, Cache-Control = %q", rec.Header().Get("Access-Control-Allow-Origin"), rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("o CORS liberou credenciais, que a API do frontend não usa")
	}
}

func TestAcceptLoginReturnsWhereToNavigate(t *testing.T) {
	t.Parallel()

	f := newFakeInteractions()
	rec := serveFrontend(t, f, http.MethodPost, "/t/acme/login-requests/desafio", frontendOrigin, `{"email":"ana@acme.com","password":"segredo"}`)
	assertResponse(t, rec, http.StatusOK, `{"redirect_to":"https://auth.acme.com/t/acme/authorize/resume?verifier=v-1"}`)
	if f.login != (application.AcceptLoginInput{Slug: "acme", Challenge: "desafio", Email: "ana@acme.com", Password: "segredo"}) {
		t.Errorf("pedido = %+v", f.login)
	}
}

func TestConsentRequestAndAnswer(t *testing.T) {
	t.Parallel()

	f := newFakeInteractions()
	rec := serveFrontend(t, f, http.MethodGet, "/t/acme/consent-requests/desafio", frontendOrigin, "")
	assertResponse(t, rec, http.StatusOK, `{"client_id":"spa","client_name":"SPA","audience":"https://billing.acme.com","scope":["invoices:read"]}`)

	for body, accept := range map[string]bool{`{"accept":true}`: true, `{"accept":false}`: false} {
		rec = serveFrontend(t, f, http.MethodPost, "/t/acme/consent-requests/desafio", frontendOrigin, body)
		assertResponse(t, rec, http.StatusOK, `{"redirect_to":"https://auth.acme.com/t/acme/authorize/resume?verifier=v-1"}`)
		if f.consent != (application.AnswerConsentInput{Slug: "acme", Challenge: "desafio", Accept: accept}) {
			t.Errorf("%s: pedido = %+v", body, f.consent)
		}
	}
}

func TestFrontendBodiesMustBeExactJSON(t *testing.T) {
	t.Parallel()

	for target, body := range map[string]string{
		"/t/acme/login-requests/desafio":   `{"email":"a","password":"b","extra":1}`,
		"/t/acme/consent-requests/desafio": `{}`,
	} {
		rec := serveFrontend(t, newFakeInteractions(), http.MethodPost, target, frontendOrigin, body)
		assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_json"}`)
	}
}

func TestFrontendErrorsMapToStatuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{application.ErrInvalidCredentials, http.StatusUnauthorized, "invalid_credentials"},
		{domain.ErrAuthorizationRequestNotFound, http.StatusNotFound, "authorization_request_not_found"},
		{domain.ErrAuthorizationRequestExpired, http.StatusGone, "authorization_request_expired"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
	}
	for _, tt := range tests {
		f := newFakeInteractions()
		f.err = fmt.Errorf("contexto: %w", tt.err)
		rec := serveFrontend(t, f, http.MethodPost, "/t/acme/login-requests/desafio", frontendOrigin, `{"email":"a","password":"b"}`)
		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
	}
}

func TestCORSAllowsOnlyTheFrontend(t *testing.T) {
	t.Parallel()

	rec := serveFrontend(t, newFakeInteractions(), http.MethodOptions, "/t/acme/login-requests/desafio", frontendOrigin, "")
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != frontendOrigin ||
		!strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "POST") ||
		rec.Header().Get("Access-Control-Allow-Headers") != "Content-Type" {
		t.Errorf("preflight = %d %v", rec.Code, rec.Header())
	}

	for _, origin := range []string{"https://evil.com", ""} {
		for _, method := range []string{http.MethodOptions, http.MethodGet} {
			rec := serveFrontend(t, newFakeInteractions(), method, "/t/acme/consent-requests/desafio", origin, "")
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s da origem %q liberou o CORS", method, origin)
			}
		}
	}
}
