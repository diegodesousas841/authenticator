package http_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const (
	issuePath    = "/t/acme/token"
	portalID     = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	portalSecret = "p@ss w:rd"
	billingAPI   = "https://billing.acme.com"
	formType     = "application/x-www-form-urlencoded"
)

// tokenRequest é uma requisição ao /token com o formulário form.
type tokenRequest struct {
	form        url.Values
	contentType string
	// basicID e basicSecret, se preenchidos, vão no Authorization, já
	// codificados como manda o RFC 6749 (seção 2.3.1).
	basicID, basicSecret string
	authorization        string
}

func clientCredentialsForm() url.Values {
	return url.Values{"grant_type": {"client_credentials"}, "scope": {"invoices:read"}, "resource": {billingAPI}}
}

func basicRequest() tokenRequest {
	return tokenRequest{form: clientCredentialsForm(), contentType: formType, basicID: portalID, basicSecret: portalSecret}
}

func postRequest() tokenRequest {
	form := clientCredentialsForm()
	form.Set("client_id", portalID)
	form.Set("client_secret", portalSecret)
	return tokenRequest{form: form, contentType: formType}
}

// serveToken faz req ao /token das rotas públicas, montadas como o cmd/api faz.
func serveToken(uc oauthhttp.UseCases, req tokenRequest) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(oauthhttp.IssuerPrefix, oauthhttp.IssuerRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	r := httptest.NewRequest(http.MethodPost, issuePath, strings.NewReader(req.form.Encode()))
	if req.contentType != "" {
		r.Header.Set("Content-Type", req.contentType)
	}
	if req.basicID != "" {
		r.SetBasicAuth(url.QueryEscape(req.basicID), url.QueryEscape(req.basicSecret))
	}
	if req.authorization != "" {
		r.Header.Set("Authorization", req.authorization)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, r)
	return rec
}

// issuing devolve UseCases cujo /token responde out e err, e guarda o pedido.
func issuing(t *testing.T, got *application.ClientCredentialsInput, out application.TokenOutput, err error) oauthhttp.UseCases {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.IssueClientCredentialsToken = useCase[application.ClientCredentialsInput, application.TokenOutput](
		func(_ context.Context, in application.ClientCredentialsInput) (application.TokenOutput, error) {
			*got = in
			return out, err
		})
	return uc
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Errorf("Cache-Control = %q e Pragma = %q, quer no-store e no-cache",
			rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
	}
}

func TestTokenIssuesWithClientCredentials(t *testing.T) {
	t.Parallel()

	issued := application.TokenOutput{AccessToken: "jwt", TokenType: "Bearer", ExpiresIn: 10 * time.Minute, Scope: "invoices:read"}
	want := application.ClientCredentialsInput{
		Slug:        "acme",
		Credentials: application.ClientCredentials{ClientID: portalID, Secret: portalSecret},
		Scope:       "invoices:read",
		Resources:   []string{billingAPI},
	}
	for name, req := range map[string]tokenRequest{"client_secret_basic": basicRequest(), "client_secret_post": postRequest()} {
		var got application.ClientCredentialsInput
		rec := serveToken(issuing(t, &got, issued, nil), req)

		assertResponse(t, rec, http.StatusOK, `{"access_token":"jwt","token_type":"Bearer","expires_in":600,"scope":"invoices:read"}`)
		assertNoStore(t, rec)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: pedido = %+v, quer %+v", name, got, want)
		}
	}
}

func TestTokenPassesEveryResourceAndAMissingScope(t *testing.T) {
	t.Parallel()

	req := basicRequest()
	req.form.Del("scope")
	req.form["resource"] = []string{billingAPI, "https://payments.acme.com"}
	req.contentType = formType + "; charset=UTF-8"
	var got application.ClientCredentialsInput
	serveToken(issuing(t, &got, application.TokenOutput{}, nil), req)

	if got.Scope != "" || !reflect.DeepEqual(got.Resources, req.form["resource"]) {
		t.Errorf("pedido = %+v, quer scope vazio e os dois resources", got)
	}
}

func TestTokenRejectsMalformedRequests(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*tokenRequest)
		status int
		code   string
	}{
		{"corpo em JSON", func(r *tokenRequest) { r.contentType = "application/json" }, http.StatusBadRequest, "invalid_request"},
		{"sem Content-Type", func(r *tokenRequest) { r.contentType = "" }, http.StatusBadRequest, "invalid_request"},
		{"sem grant_type", func(r *tokenRequest) { r.form.Del("grant_type") }, http.StatusBadRequest, "invalid_request"},
		{"grant sem suporte", func(r *tokenRequest) { r.form.Set("grant_type", "password") }, http.StatusBadRequest, "unsupported_grant_type"},
		{"scope repetido", func(r *tokenRequest) { r.form.Add("scope", "invoices:write") }, http.StatusBadRequest, "invalid_request"},
		{"grant_type repetido", func(r *tokenRequest) { r.form.Add("grant_type", "client_credentials") }, http.StatusBadRequest, "invalid_request"},
		{"basic e segredo no corpo", func(r *tokenRequest) { r.form.Set("client_secret", portalSecret) }, http.StatusBadRequest, "invalid_request"},
		{"basic e outro client_id no corpo", func(r *tokenRequest) { r.form.Set("client_id", "outro") }, http.StatusBadRequest, "invalid_request"},
		{"sem credenciais", func(r *tokenRequest) { r.basicID = "" }, http.StatusUnauthorized, "invalid_client"},
		{"Authorization que não é Basic", func(r *tokenRequest) { r.basicID, r.authorization = "", "Bearer x" }, http.StatusUnauthorized, "invalid_client"},
		{"Basic malformado", func(r *tokenRequest) { r.basicID, r.authorization = "", "Basic %%%" }, http.StatusUnauthorized, "invalid_client"},
		{"Basic com escape inválido", func(r *tokenRequest) { r.basicID, r.authorization = "", "Basic JXp6Ong=" }, http.StatusUnauthorized, "invalid_client"},
	}
	for _, tt := range tests {
		req := basicRequest()
		tt.change(&req)
		rec := serveToken(unexpectedUseCases(t), req)

		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
		assertNoStore(t, rec)
		if req.basicID == "" && req.authorization == "" && rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s: WWW-Authenticate sem o client ter tentado o Basic", tt.name)
		}
	}
}

func TestTokenChallengesBasicWhenItFails(t *testing.T) {
	t.Parallel()

	var got application.ClientCredentialsInput
	failing := fmt.Errorf("contexto: %w", application.ErrInvalidClient)

	rec := serveToken(issuing(t, &got, application.TokenOutput{}, failing), basicRequest())
	assertResponse(t, rec, http.StatusUnauthorized, `{"error":"invalid_client"}`)
	if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Errorf("WWW-Authenticate = %q, quer o desafio Basic", rec.Header().Get("WWW-Authenticate"))
	}

	rec = serveToken(issuing(t, &got, application.TokenOutput{}, failing), postRequest())
	assertResponse(t, rec, http.StatusUnauthorized, `{"error":"invalid_client"}`)
	if rec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("WWW-Authenticate = %q num client que não usou o Basic", rec.Header().Get("WWW-Authenticate"))
	}
}

func TestTokenMapsErrorsToStatuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{domain.ErrUnauthorizedClient, http.StatusBadRequest, "unauthorized_client"},
		{domain.ErrInvalidScope, http.StatusBadRequest, "invalid_scope"},
		{domain.ErrInvalidTarget, http.StatusBadRequest, "invalid_target"},
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{application.ErrSigningKeyNotFound, http.StatusServiceUnavailable, "signing_key_not_found"},
		{errors.New("banco fora do ar"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		var got application.ClientCredentialsInput
		rec := serveToken(issuing(t, &got, application.TokenOutput{}, fmt.Errorf("contexto: %w", tt.err)), basicRequest())

		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
		assertNoStore(t, rec)
	}
}

func TestTokenRedeemsAnAuthorizationCode(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.AuthorizationCodeInput
	uc.RedeemAuthorizationCode = useCase[application.AuthorizationCodeInput, application.TokenOutput](
		func(_ context.Context, in application.AuthorizationCodeInput) (application.TokenOutput, error) {
			got = in
			return application.TokenOutput{AccessToken: "jwt", TokenType: "Bearer", ExpiresIn: 10 * time.Minute, Scope: "invoices:read"}, nil
		})
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {"codigo"}, "redirect_uri": {"https://app.acme.com/cb"},
		"code_verifier": {"verificador"}, "client_id": {"spa"},
	}
	rec := serveToken(uc, tokenRequest{form: form, contentType: formType})

	assertResponse(t, rec, http.StatusOK, `{"access_token":"jwt","token_type":"Bearer","expires_in":600,"scope":"invoices:read"}`)
	assertNoStore(t, rec)
	want := application.AuthorizationCodeInput{
		Slug: "acme", Credentials: application.ClientCredentials{ClientID: "spa"},
		Code: "codigo", RedirectURI: "https://app.acme.com/cb", CodeVerifier: "verificador",
	}
	if got != want {
		t.Errorf("pedido = %+v\nquer %+v", got, want)
	}
}

func TestTokenAnswersInvalidGrant(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.RedeemAuthorizationCode = useCase[application.AuthorizationCodeInput, application.TokenOutput](
		func(context.Context, application.AuthorizationCodeInput) (application.TokenOutput, error) {
			return application.TokenOutput{}, fmt.Errorf("contexto: %w", domain.ErrInvalidGrant)
		})
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {"spa"}}
	assertResponse(t, serveToken(uc, tokenRequest{form: form, contentType: formType}), http.StatusBadRequest, `{"error":"invalid_grant"}`)
}

// Sem segredo, quem recusa é o caso de uso do grant: o client_credentials
// exige o segredo, e o client recebe invalid_client.
func TestTokenPassesAClientWithoutSecretToTheGrant(t *testing.T) {
	t.Parallel()

	req := basicRequest()
	req.basicID = ""
	req.form.Set("client_id", portalID)
	var got application.ClientCredentialsInput
	rec := serveToken(issuing(t, &got, application.TokenOutput{}, application.ErrInvalidClient), req)
	assertResponse(t, rec, http.StatusUnauthorized, `{"error":"invalid_client"}`)
	if got.Credentials != (application.ClientCredentials{ClientID: portalID}) {
		t.Errorf("credenciais = %+v", got.Credentials)
	}
}
