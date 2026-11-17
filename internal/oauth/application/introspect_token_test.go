package application_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// fakeVerifier aceita só jwtShaped, e só com alguma chave, e guarda as chaves
// que recebeu.
type fakeVerifier struct {
	claims application.AccessTokenClaims
	keys   []domain.PublicKey
}

func (f *fakeVerifier) Verify(raw string, keys []domain.PublicKey) (application.AccessTokenClaims, error) {
	f.keys = keys
	if raw != jwtShaped || len(keys) == 0 {
		return application.AccessTokenClaims{}, application.ErrUnverifiedToken
	}
	return f.claims, nil
}

// introspectFixture é a família de refreshFixture, agora do portal, um client
// confidential, e um access token válido até fixedTime + 10 minutos.
type introspectFixture struct {
	*refreshFixture
	verifier *fakeVerifier
}

func newIntrospectFixture(t *testing.T) *introspectFixture {
	t.Helper()
	f := &introspectFixture{refreshFixture: newRefreshFixture(t)}
	f.clock.now = fixedTime.Add(time.Minute)
	f.family.ClientID = portalID
	if err := f.refresh.Open(t.Context(), f.family, f.family.Issue(opaqueHash(t, 1), fixedTime)); err != nil {
		t.Fatal(err)
	}
	f.verifier = &fakeVerifier{claims: application.AccessTokenClaims{
		ID: jtiOne, Issuer: acmeIssuerURL, Subject: anaID, Audience: billingAPI, ClientID: spaID, Scope: "invoices:read",
		IssuedAt: fixedTime, ExpiresAt: fixedTime.Add(domain.AccessTokenLifetime),
	}}
	return f
}

func (f *introspectFixture) introspect(t *testing.T) *application.IntrospectToken {
	t.Helper()
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	return application.NewIntrospectToken(application.IntrospectTokenDeps{
		Tenants: fakeTenants{}, Clients: f.clients, Refresh: f.refresh, Keys: f.keys, Verifier: f.verifier,
		Clock: f.clock, IssuerBase: base, Policy: mustPolicy(t),
	})
}

func introspectInput(token string) application.IntrospectTokenInput {
	return application.IntrospectTokenInput{
		Slug: "acme", Credentials: application.ClientCredentials{ClientID: portalID, Secret: portalSecret}, Token: token,
	}
}

func TestIntrospectDescribesAValidAccessToken(t *testing.T) {
	t.Parallel()

	f := newIntrospectFixture(t)
	out, err := f.introspect(t).Execute(t.Context(), introspectInput(jwtShaped))
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	want := application.IntrospectTokenOutput{
		Active: true, TokenType: application.TokenTypeBearer, Scope: "invoices:read", ClientID: spaID, Subject: anaID,
		Audience: billingAPI, Issuer: acmeIssuerURL, TokenID: jtiOne, IssuedAt: fixedTime, ExpiresAt: fixedTime.Add(domain.AccessTokenLifetime),
	}
	if out != want {
		t.Errorf("Execute = %+v\nquer %+v", out, want)
	}
	if len(f.verifier.keys) != 1 || string(f.verifier.keys[0].JWK()) != `{"kid":"`+keyOne+`"}` {
		t.Errorf("chaves para verificar = %v, quer só as publicadas", f.verifier.keys)
	}
}

func TestIntrospectDescribesTheClientsActiveRefresh(t *testing.T) {
	t.Parallel()

	f := newIntrospectFixture(t)
	out, err := f.introspect(t).Execute(t.Context(), introspectInput(opaque(1)))
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	want := application.IntrospectTokenOutput{
		Active: true, Scope: "invoices:read invoices:write", ClientID: portalID, Subject: anaID, Audience: billingAPI,
		Issuer: acmeIssuerURL, IssuedAt: fixedTime, ExpiresAt: f.family.ExpiresAt,
	}
	if out != want {
		t.Errorf("Execute = %+v\nquer %+v", out, want)
	}
}

func TestIntrospectReportsInactiveTokens(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		token  string
		change func(*introspectFixture)
	}{
		{"access token vencido", jwtShaped, func(f *introspectFixture) { f.clock.now = fixedTime.Add(domain.AccessTokenLifetime) }},
		{"access token de outro issuer", jwtShaped, func(f *introspectFixture) { f.verifier.claims.Issuer = "https://auth.acme.com/t/globex" }},
		{"assinatura inválida", jwtShaped + "x", func(*introspectFixture) {}},
		{"tenant sem chave", jwtShaped, func(f *introspectFixture) { f.keys = newFakeKeys() }},
		{"refresh desconhecido", opaque(77), func(*introspectFixture) {}},
		{"refresh de outro client", opaque(1), func(f *introspectFixture) {
			f.family.ClientID = spaID
			_ = f.refresh.Open(t.Context(), f.family, f.family.Issue(opaqueHash(t, 1), fixedTime))
		}},
		{"refresh já usado", opaque(1), func(f *introspectFixture) {
			_ = f.refresh.Rotate(t.Context(), f.family.TenantID, opaqueHash(t, 1), f.family.Issue(opaqueHash(t, 2), fixedTime))
		}},
		{"família vencida", opaque(1), func(f *introspectFixture) { f.clock.now = f.family.ExpiresAt }},
		{"token sem forma conhecida", "x", func(*introspectFixture) {}},
	}
	for _, tt := range tests {
		f := newIntrospectFixture(t)
		tt.change(f)
		out, err := f.introspect(t).Execute(t.Context(), introspectInput(tt.token))
		if err != nil || out != (application.IntrospectTokenOutput{}) {
			t.Errorf("%s: Execute = %+v, %v; quer só active false", tt.name, out, err)
		}
	}
}

func TestIntrospectFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.IntrospectTokenInput, *introspectFixture)
		want   error
	}{
		{"sem token", func(in *application.IntrospectTokenInput, _ *introspectFixture) { in.Token = "" }, domain.ErrInvalidRequest},
		{"tenant desconhecido", func(in *application.IntrospectTokenInput, _ *introspectFixture) { in.Slug = "globex" }, application.ErrTenantNotFound},
		{"client public", func(in *application.IntrospectTokenInput, _ *introspectFixture) {
			in.Credentials = application.ClientCredentials{ClientID: spaID}
		}, application.ErrInvalidClient},
		{"falha ao ler as chaves", func(_ *application.IntrospectTokenInput, f *introspectFixture) { f.keys.readErr = errBoom }, errBoom},
	}
	for _, tt := range tests {
		f := newIntrospectFixture(t)
		in := introspectInput(jwtShaped)
		tt.change(&in, f)
		if _, err := f.introspect(t).Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}
