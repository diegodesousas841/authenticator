package http_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const (
	authorizeQuery = "/t/acme/authorize?response_type=code&client_id=spa&redirect_uri=https%3A%2F%2Fapp.acme.com%2Fcb" +
		"&scope=invoices%3Aread&state=xyz&code_challenge=abc&code_challenge_method=S256" +
		"&resource=https%3A%2F%2Fbilling.acme.com&resource=https%3A%2F%2Fpayments.acme.com&nonce=n-0S6"
	loginPage = "https://login.acme.com/login?login_challenge=c&tenant=acme"
)

// serveBrowser faz um GET de navegador a target, com o cabeçalho Cookie dado.
func serveBrowser(uc oauthhttp.UseCases, target string, cookies ...string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(oauthhttp.IssuerPrefix, oauthhttp.IssuerRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	r := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	for _, cookie := range cookies {
		r.Header.Add("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, r)
	return rec
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func assertBrowserCookie(t *testing.T, cookie *http.Cookie, value string) {
	t.Helper()
	if cookie == nil || cookie.Value != value || cookie.Path != "/t/acme" || !cookie.HttpOnly || !cookie.Secure ||
		cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie = %+v, quer %q, Path=/t/acme, HttpOnly, Secure e SameSite=Lax", cookie, value)
	}
}

func authorizing(t *testing.T, got *application.AuthorizeInput, out application.AuthorizeOutput, err error) oauthhttp.UseCases {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.Authorize = useCase[application.AuthorizeInput, application.AuthorizeOutput](
		func(_ context.Context, in application.AuthorizeInput) (application.AuthorizeOutput, error) {
			*got = in
			return out, err
		})
	return uc
}

func TestAuthorizeRedirectsAndSetsTheRequestCookie(t *testing.T) {
	t.Parallel()

	var got application.AuthorizeInput
	uc := authorizing(t, &got, application.AuthorizeOutput{RedirectTo: loginPage, Binding: "pedido"}, nil)
	rec := serveBrowser(uc, authorizeQuery, "authenticator_session=sessao")

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != loginPage || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("resposta = %d, Location %q, Cache-Control %q", rec.Code, rec.Header().Get("Location"), rec.Header().Get("Cache-Control"))
	}
	request := cookieNamed(rec, "authenticator_request")
	assertBrowserCookie(t, request, "pedido")
	if request != nil && request.MaxAge != int(domain.AuthorizationRequestLifetime.Seconds()) {
		t.Errorf("MaxAge do cookie do pedido = %d", request.MaxAge)
	}
	if cookieNamed(rec, "authenticator_session") != nil {
		t.Error("gravou o cookie de sessão sem o caso de uso pedir")
	}
	want := application.AuthorizeInput{
		Slug: "acme", ResponseType: "code", ClientID: "spa", RedirectURI: "https://app.acme.com/cb", Scope: "invoices:read",
		State: "xyz", CodeChallenge: "abc", CodeChallengeMethod: "S256",
		Resources: []string{"https://billing.acme.com", "https://payments.acme.com"}, Nonce: "n-0S6", Session: "sessao",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pedido = %+v\nquer %+v", got, want)
	}
}

func TestAuthorizeRejectsRepeatedParametersWithoutRedirecting(t *testing.T) {
	t.Parallel()

	rec := serveBrowser(unexpectedUseCases(t), authorizeQuery+"&redirect_uri=https%3A%2F%2Fevil.com")
	assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_request"}`)
}

func TestAuthorizeErrorsAnswerWithoutRedirecting(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{application.ErrInvalidClient, http.StatusBadRequest, "invalid_client"},
		{domain.ErrInvalidRedirectURI, http.StatusBadRequest, "invalid_redirect_uri"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{errors.New("banco fora do ar"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		var got application.AuthorizeInput
		rec := serveBrowser(authorizing(t, &got, application.AuthorizeOutput{}, fmt.Errorf("contexto: %w", tt.err)), authorizeQuery)
		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
		if rec.Header().Get("Location") != "" || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s: erro com Location ou WWW-Authenticate", tt.code)
		}
	}
}

func resuming(t *testing.T, got *application.ResumeInput, out application.AuthorizeOutput, err error) oauthhttp.UseCases {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.Resume = useCase[application.ResumeInput, application.AuthorizeOutput](
		func(_ context.Context, in application.ResumeInput) (application.AuthorizeOutput, error) {
			*got = in
			return out, err
		})
	return uc
}

func TestResumeOpensTheSessionAndRedirects(t *testing.T) {
	t.Parallel()

	expires := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	out := application.AuthorizeOutput{RedirectTo: "https://login.acme.com/consent?consent_challenge=c", Session: "sessao", SessionExpiresAt: expires}
	var got application.ResumeInput
	rec := serveBrowser(resuming(t, &got, out, nil), "/t/acme/authorize/resume?verifier=v",
		"authenticator_request=pedido")

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != out.RedirectTo {
		t.Errorf("resposta = %d, Location %q", rec.Code, rec.Header().Get("Location"))
	}
	session := cookieNamed(rec, "authenticator_session")
	assertBrowserCookie(t, session, "sessao")
	if session != nil && !session.Expires.Equal(expires) {
		t.Errorf("Expires da sessão = %s, quer %s", session.Expires, expires)
	}
	if got != (application.ResumeInput{Slug: "acme", Verifier: "v", Binding: "pedido"}) {
		t.Errorf("pedido = %+v", got)
	}
}

func TestResumeErrorsAnswerWithoutRedirecting(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{domain.ErrAuthorizationRequestNotFound, http.StatusNotFound, "authorization_request_not_found"},
		{domain.ErrAuthorizationRequestExpired, http.StatusGone, "authorization_request_expired"},
	}
	for _, tt := range tests {
		var got application.ResumeInput
		rec := serveBrowser(resuming(t, &got, application.AuthorizeOutput{}, fmt.Errorf("contexto: %w", tt.err)), "/t/acme/authorize/resume?verifier=v")
		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
		if got.Binding != "" {
			t.Errorf("Binding = %q sem o cookie do pedido", got.Binding)
		}
	}
}
