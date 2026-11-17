package http_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const (
	revokePath     = "/t/acme/revoke"
	introspectPath = "/t/acme/introspect"
)

// serveForm faz req a path das rotas públicas, montadas como o cmd/api faz.
func serveForm(uc oauthhttp.UseCases, path string, req tokenRequest) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(oauthhttp.IssuerPrefix, oauthhttp.IssuerRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(req.form.Encode()))
	if req.contentType != "" {
		r.Header.Set("Content-Type", req.contentType)
	}
	if req.basicID != "" {
		r.SetBasicAuth(url.QueryEscape(req.basicID), url.QueryEscape(req.basicSecret))
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, r)
	return rec
}

func revoking(t *testing.T, got *application.RevokeTokenInput, err error) oauthhttp.UseCases {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.RevokeToken = useCase[application.RevokeTokenInput, application.RevokeTokenOutput](
		func(_ context.Context, in application.RevokeTokenInput) (application.RevokeTokenOutput, error) {
			*got = in
			return application.RevokeTokenOutput{}, err
		})
	return uc
}

func TestRevokeAnswers200WithoutBody(t *testing.T) {
	t.Parallel()

	var got application.RevokeTokenInput
	form := url.Values{"token": {"refresh"}, "token_type_hint": {"refresh_token"}, "client_id": {"spa"}}
	rec := serveForm(revoking(t, &got, nil), revokePath, tokenRequest{form: form, contentType: formType})

	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("resposta = %d %q, quer 200 vazio", rec.Code, rec.Body)
	}
	want := application.RevokeTokenInput{Slug: "acme", Credentials: application.ClientCredentials{ClientID: "spa"}, Token: "refresh"}
	if got != want {
		t.Errorf("pedido = %+v\nquer %+v", got, want)
	}
}

func TestRevokeErrors(t *testing.T) {
	t.Parallel()

	var got application.RevokeTokenInput
	form := url.Values{"token": {"jwt"}}
	rec := serveForm(revoking(t, &got, domain.ErrUnsupportedTokenType), revokePath,
		tokenRequest{form: form, contentType: formType, basicID: portalID, basicSecret: portalSecret})
	assertResponse(t, rec, http.StatusBadRequest, `{"error":"unsupported_token_type"}`)

	rec = serveForm(revoking(t, &got, application.ErrInvalidClient), revokePath,
		tokenRequest{form: form, contentType: formType, basicID: portalID, basicSecret: "errado"})
	assertResponse(t, rec, http.StatusUnauthorized, `{"error":"invalid_client"}`)
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 de Basic sem o desafio")
	}

	rec = serveForm(unexpectedUseCases(t), revokePath, tokenRequest{form: form, contentType: "application/json"})
	assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_request"}`)
}

func introspecting(t *testing.T, got *application.IntrospectTokenInput, out application.IntrospectTokenOutput) oauthhttp.UseCases {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.IntrospectToken = useCase[application.IntrospectTokenInput, application.IntrospectTokenOutput](
		func(_ context.Context, in application.IntrospectTokenInput) (application.IntrospectTokenOutput, error) {
			*got = in
			if in.Credentials.Secret != portalSecret {
				return application.IntrospectTokenOutput{}, application.ErrInvalidClient
			}
			return out, nil
		})
	return uc
}

func TestIntrospectDescribesAnActiveToken(t *testing.T) {
	t.Parallel()

	issued := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	out := application.IntrospectTokenOutput{
		Active: true, TokenType: "Bearer", Scope: "invoices:read", ClientID: "spa", Subject: "ana", Audience: billingAPI,
		Issuer: "https://auth.acme.com/t/acme", TokenID: "jti", IssuedAt: issued, ExpiresAt: issued.Add(10 * time.Minute),
	}
	var got application.IntrospectTokenInput
	rec := serveForm(introspecting(t, &got, out), introspectPath,
		tokenRequest{form: url.Values{"token": {"jwt"}}, contentType: formType, basicID: portalID, basicSecret: portalSecret})

	assertResponse(t, rec, http.StatusOK, `{"active":true,"token_type":"Bearer","scope":"invoices:read","client_id":"spa",`+
		`"sub":"ana","aud":"https://billing.acme.com","iss":"https://auth.acme.com/t/acme","jti":"jti",`+
		`"iat":1794916800,"exp":1794917400}`)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("a introspecção pode ficar em cache")
	}
	if got.Token != "jwt" || got.Slug != "acme" || got.Credentials.ClientID != portalID {
		t.Errorf("pedido = %+v", got)
	}
}

func TestIntrospectOfAnInactiveTokenIsOnlyActiveFalse(t *testing.T) {
	t.Parallel()

	var got application.IntrospectTokenInput
	rec := serveForm(introspecting(t, &got, application.IntrospectTokenOutput{}), introspectPath,
		tokenRequest{form: url.Values{"token": {"x"}}, contentType: formType, basicID: portalID, basicSecret: portalSecret})
	assertResponse(t, rec, http.StatusOK, `{"active":false}`)

	rec = serveForm(introspecting(t, &got, application.IntrospectTokenOutput{}), introspectPath,
		tokenRequest{form: url.Values{"token": {"x"}, "client_id": {"spa"}}, contentType: formType})
	assertResponse(t, rec, http.StatusUnauthorized, `{"error":"invalid_client"}`)
}
