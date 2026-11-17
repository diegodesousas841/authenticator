package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// jwtShaped tem a forma de um access token: três partes em BASE64URL.
const jwtShaped = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJl"

func (f *refreshFixture) revoke() *application.RevokeToken {
	return application.NewRevokeToken(application.RevokeTokenDeps{
		Tenants: fakeTenants{}, Clients: f.clients, Directory: f.directory, Refresh: f.refresh,
	})
}

func revokeInput(token string) application.RevokeTokenInput {
	return application.RevokeTokenInput{Slug: "acme", Credentials: application.ClientCredentials{ClientID: spaID}, Token: token}
}

func TestRevokeRemovesTheWholeFamilyOfTheClientsRefresh(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	if _, err := f.revoke().Execute(t.Context(), revokeInput(opaque(1))); err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if len(f.refresh.families) != 0 || len(f.refresh.tokens) != 0 {
		t.Errorf("sobraram %d famílias e %d refresh", len(f.refresh.families), len(f.refresh.tokens))
	}
}

func TestRevokeIgnoresTokensItCannotRevokeForTheClient(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   application.RevokeTokenInput
	}{
		{"refresh desconhecido", revokeInput(opaque(77))},
		{"token sem forma conhecida", revokeInput("x")},
		{"refresh de outro client", application.RevokeTokenInput{
			Slug: "acme", Credentials: application.ClientCredentials{ClientID: portalID, Secret: portalSecret}, Token: opaque(1),
		}},
	}
	for _, tt := range tests {
		f := newRefreshFixture(t)
		if _, err := f.revoke().Execute(t.Context(), tt.in); err != nil {
			t.Errorf("%s: Execute = %v, quer nil", tt.name, err)
		}
		if len(f.refresh.families) != 1 {
			t.Errorf("%s: a família foi revogada", tt.name)
		}
	}
}

func TestRevokeFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.RevokeTokenInput, *refreshFixture)
		want   error
	}{
		{"access token", func(in *application.RevokeTokenInput, _ *refreshFixture) { in.Token = jwtShaped }, domain.ErrUnsupportedTokenType},
		{"sem token", func(in *application.RevokeTokenInput, _ *refreshFixture) { in.Token = "" }, domain.ErrInvalidRequest},
		{"tenant desconhecido", func(in *application.RevokeTokenInput, _ *refreshFixture) { in.Slug = "globex" }, application.ErrTenantNotFound},
		{"client desconhecido", func(in *application.RevokeTokenInput, _ *refreshFixture) { in.Credentials.ClientID = "outro" }, application.ErrInvalidClient},
		{"confidential sem segredo", func(_ *application.RevokeTokenInput, f *refreshFixture) {
			f.directory.client.Type = "confidential"
		}, application.ErrInvalidClient},
		{"falha ao revogar", func(_ *application.RevokeTokenInput, f *refreshFixture) { f.refresh.err = errBoom }, errBoom},
	}
	for _, tt := range tests {
		f := newRefreshFixture(t)
		in := revokeInput(opaque(1))
		tt.change(&in, f)
		if _, err := f.revoke().Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}
