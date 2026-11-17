package http_test

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
)

func TestTokenRefreshesAndReturnsTheNextRefresh(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.RefreshTokenInput
	uc.RefreshAccessToken = useCase[application.RefreshTokenInput, application.TokenOutput](
		func(_ context.Context, in application.RefreshTokenInput) (application.TokenOutput, error) {
			got = in
			return application.TokenOutput{
				AccessToken: "jwt", TokenType: "Bearer", ExpiresIn: 10 * time.Minute, Scope: "invoices:read openid", RefreshToken: "proximo",
				IDToken: "idjwt",
			}, nil
		})
	form := url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {"atual"}, "scope": {"invoices:read"},
		"resource": {billingAPI}, "client_id": {"spa"},
	}
	rec := serveToken(uc, tokenRequest{form: form, contentType: formType})

	assertResponse(t, rec, http.StatusOK,
		`{"access_token":"jwt","token_type":"Bearer","expires_in":600,"scope":"invoices:read openid","refresh_token":"proximo","id_token":"idjwt"}`)
	assertNoStore(t, rec)
	want := application.RefreshTokenInput{
		Slug: "acme", Credentials: application.ClientCredentials{ClientID: "spa"}, RefreshToken: "atual",
		Scope: "invoices:read", Resources: []string{billingAPI},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pedido = %+v\nquer %+v", got, want)
	}
}

func TestTokenRefreshWithBasicCredentials(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.RefreshTokenInput
	uc.RefreshAccessToken = useCase[application.RefreshTokenInput, application.TokenOutput](
		func(_ context.Context, in application.RefreshTokenInput) (application.TokenOutput, error) {
			got = in
			return application.TokenOutput{}, application.ErrInvalidClient
		})
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"atual"}}
	rec := serveToken(uc, tokenRequest{form: form, contentType: formType, basicID: portalID, basicSecret: portalSecret})

	assertResponse(t, rec, http.StatusUnauthorized, `{"error":"invalid_client"}`)
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 de Basic sem o desafio")
	}
	if got.Credentials != (application.ClientCredentials{ClientID: portalID, Secret: portalSecret}) || got.Resources != nil {
		t.Errorf("pedido = %+v", got)
	}
}
