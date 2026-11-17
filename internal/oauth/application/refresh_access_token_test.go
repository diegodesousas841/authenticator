package application_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// refreshFixture é uma família da SPA para ana, com ler e escrever faturas,
// aberta em fixedTime com o refresh opaque(1). A SPA tem o grant
// refresh_token, e ana ainda tem só invoices:read.
type refreshFixture struct {
	refresh     *fakeRefresh
	directory   *fakeDirectory
	permissions *fakeUserPermissions
	clients     *fakeClients
	keys        *fakeKeys
	signer      *fakeSigner
	tokens      *fakeOpaqueTokens
	idSigner    *fakeIDSigner
	clock       *fakeClock
	family      domain.RefreshFamily
}

func newRefreshFixture(t *testing.T) *refreshFixture {
	t.Helper()
	id, err := domain.ParseFamilyID(familyOne)
	if err != nil {
		t.Fatal(err)
	}
	resource, err := domain.ParseResource([]string{billingAPI})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := domain.ParseScope("invoices:read invoices:write")
	if err != nil {
		t.Fatal(err)
	}
	f := &refreshFixture{
		refresh: newFakeRefresh(), directory: newFakeDirectory(), permissions: &fakeUserPermissions{held: []string{"invoices:read"}},
		clients: newFakeClients(), keys: newFakeKeys(storedKey(t, keyOne, fixedTime.Add(-time.Hour))), signer: &fakeSigner{},
		tokens: &fakeOpaqueTokens{next: refreshBase}, idSigner: &fakeIDSigner{}, clock: &fakeClock{now: fixedTime.Add(time.Hour)},
	}
	f.directory.client.GrantTypes = []string{"authorization_code", "refresh_token"}
	f.family = domain.RefreshFamily{
		ID: id, TenantID: mustTenantID(t, tenantA), ClientID: spaID, UserID: anaID, Resource: resource, Scope: scope,
		AuthTime: fixedTime, CreatedAt: fixedTime, ExpiresAt: fixedTime.Add(domain.RefreshFamilyLifetime),
	}
	if err := f.refresh.Open(t.Context(), f.family, f.family.Issue(opaqueHash(t, 1), fixedTime)); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *refreshFixture) useCase(t *testing.T) *application.RefreshAccessToken {
	t.Helper()
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	return application.NewRefreshAccessToken(application.RefreshTokenDeps{
		Tenants: fakeTenants{}, Clients: f.clients, Directory: f.directory, Refresh: f.refresh, Permissions: f.permissions,
		Keys: f.keys, IDs: fakeTokenIDs{}, Opener: fakeOpener{}, Signer: f.signer, IDSigner: f.idSigner, Tokens: f.tokens,
		Clock: f.clock, IssuerBase: base,
	})
}

func refreshInput() application.RefreshTokenInput {
	return application.RefreshTokenInput{
		Slug: "acme", Credentials: application.ClientCredentials{ClientID: spaID}, RefreshToken: opaque(1),
	}
}

func TestRefreshRotatesAndIssuesThePermissionsTheUserStillHas(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	out, err := f.useCase(t).Execute(t.Context(), refreshInput())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if !strings.HasPrefix(out.AccessToken, keyOne+".") || out.Scope != "invoices:read" || out.RefreshToken != opaque(refreshBase+1) {
		t.Errorf("Execute = %+v", out)
	}
	signed := f.signer.signed
	if signed.Subject != anaID || signed.ClientID != spaID || signed.Audience.String() != billingAPI || signed.Issuer.String() != acmeIssuerURL {
		t.Errorf("token assinado = %+v", signed)
	}
	asked := f.permissions.last
	if asked.UserID != anaID || asked.Requested.String() != "invoices:read invoices:write" || len(asked.Allowed) != 2 {
		t.Errorf("permissões pedidas = %+v", asked)
	}

	_, old, _ := f.refresh.Find(t.Context(), f.family.TenantID, opaqueHash(t, 1))
	_, next, err := f.refresh.Find(t.Context(), f.family.TenantID, opaqueHash(t, refreshBase+1))
	if !old.Used || err != nil || next.Used || next.FamilyID != f.family.ID {
		t.Errorf("antigo = %+v, novo = %+v, %v", old, next, err)
	}
}

func TestRefreshCanNarrowTheScope(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	in := refreshInput()
	in.Scope, in.Resources = "invoices:read", []string{billingAPI}
	if _, err := f.useCase(t).Execute(t.Context(), in); err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if got := f.permissions.last.Requested.String(); got != "invoices:read" {
		t.Errorf("permissões pedidas = %q, quer invoices:read", got)
	}
}

func TestRefreshReuseRevokesTheWholeFamily(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	uc := f.useCase(t)
	if _, err := uc.Execute(t.Context(), refreshInput()); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Execute(t.Context(), refreshInput()); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("reuso = %v, quer ErrInvalidGrant", err)
	}
	if len(f.refresh.families) != 0 || len(f.refresh.tokens) != 0 {
		t.Errorf("a família sobreviveu ao reuso: %d famílias, %d refresh", len(f.refresh.families), len(f.refresh.tokens))
	}
	next := refreshInput()
	next.RefreshToken = opaque(refreshBase + 1)
	if _, err := uc.Execute(t.Context(), next); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("o refresh novo serviu depois do reuso: %v", err)
	}
}

func TestRefreshLosingAConcurrentRotationRevokesTheFamily(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	f.refresh.rotateErr = errors.Join(domain.ErrInvalidGrant, domain.ErrRefreshTokenReused)
	if _, err := f.useCase(t).Execute(t.Context(), refreshInput()); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("Execute = %v, quer ErrInvalidGrant", err)
	}
	if len(f.refresh.families) != 0 {
		t.Error("a família sobreviveu à troca concorrente")
	}
}

func TestRefreshFailuresKeepTheRefreshUnspent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.RefreshTokenInput, *refreshFixture)
		want   error
	}{
		{"tenant desconhecido", func(in *application.RefreshTokenInput, _ *refreshFixture) { in.Slug = "globex" }, application.ErrTenantNotFound},
		{"client desconhecido", func(in *application.RefreshTokenInput, _ *refreshFixture) { in.Credentials.ClientID = "outro" }, application.ErrInvalidClient},
		{"segredo errado", func(in *application.RefreshTokenInput, _ *refreshFixture) {
			in.Credentials = application.ClientCredentials{ClientID: portalID, Secret: "x"}
		}, application.ErrInvalidClient},
		{"client sem o grant", func(_ *application.RefreshTokenInput, f *refreshFixture) {
			f.directory.client.GrantTypes = []string{"authorization_code"}
		}, domain.ErrUnauthorizedClient},
		{"refresh de outro client", func(in *application.RefreshTokenInput, f *refreshFixture) {
			in.Credentials = application.ClientCredentials{ClientID: portalID, Secret: portalSecret}
			f.clients.client.GrantTypes = []string{"authorization_code", "refresh_token"}
		}, domain.ErrInvalidGrant},
		{"refresh malformado", func(in *application.RefreshTokenInput, _ *refreshFixture) { in.RefreshToken = "x" }, domain.ErrInvalidGrant},
		{"refresh desconhecido", func(in *application.RefreshTokenInput, _ *refreshFixture) { in.RefreshToken = opaque(77) }, domain.ErrInvalidGrant},
		{"scope malformado", func(in *application.RefreshTokenInput, _ *refreshFixture) { in.Scope = "a  b" }, domain.ErrInvalidScope},
		{"scope fora da família", func(in *application.RefreshTokenInput, _ *refreshFixture) { in.Scope = "invoices:delete" }, domain.ErrInvalidScope},
		{"outra API", func(in *application.RefreshTokenInput, _ *refreshFixture) {
			in.Resources = []string{"https://crm.acme.com"}
		}, domain.ErrInvalidTarget},
		{"família vencida", func(_ *application.RefreshTokenInput, f *refreshFixture) {
			f.clock.now = f.family.ExpiresAt
		}, domain.ErrInvalidGrant},
		{"usuário sem permissão", func(_ *application.RefreshTokenInput, f *refreshFixture) { f.permissions.held = nil }, domain.ErrInvalidScope},
		{"falha ao calcular permissões", func(_ *application.RefreshTokenInput, f *refreshFixture) { f.permissions.err = errBoom }, errBoom},
		{"tenant sem chave", func(_ *application.RefreshTokenInput, f *refreshFixture) { f.keys = newFakeKeys() }, application.ErrSigningKeyNotFound},
		{"falha ao gerar o refresh", func(_ *application.RefreshTokenInput, f *refreshFixture) { f.tokens.err = errBoom }, errBoom},
	}
	for _, tt := range tests {
		f := newRefreshFixture(t)
		in := refreshInput()
		tt.change(&in, f)
		if _, err := f.useCase(t).Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
		if _, token, err := f.refresh.Find(t.Context(), f.family.TenantID, opaqueHash(t, 1)); err != nil || token.Used {
			t.Errorf("%s: o refresh foi gasto: %+v, %v", tt.name, token, err)
		}
	}
}
