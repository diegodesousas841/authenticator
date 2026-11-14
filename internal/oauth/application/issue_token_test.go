package application_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	portalID      = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	portalSecret  = "segredo-do-portal" //nolint:gosec // G101: segredo falso, só do teste
	jtiOne        = "3d9c1b2a-8e7f-4a6b-9c5d-0e1f2a3b4c5d"
	billingAPI    = "https://billing.acme.com"
	billingAPIID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8aff"
	acmeIssuerURL = "https://auth.acme.com/t/acme"
)

// fakeClients autentica só o portal, com o segredo dele.
type fakeClients struct {
	client application.AuthenticatedClient
	err    error
}

func newFakeClients() *fakeClients {
	return &fakeClients{client: application.AuthenticatedClient{
		ID:            portalID,
		GrantTypes:    []string{"client_credentials"},
		DefaultScopes: []application.ClientScope{{APIID: billingAPIID, Permission: "invoices:read"}},
	}}
}

func (f *fakeClients) Authenticate(_ context.Context, tenantID domain.TenantID, credentials application.ClientCredentials) (application.AuthenticatedClient, error) {
	if f.err != nil {
		return application.AuthenticatedClient{}, f.err
	}
	if tenantID.String() != tenantA || credentials.ClientID != portalID || credentials.Secret != portalSecret {
		return application.AuthenticatedClient{}, application.ErrInvalidClient
	}
	return f.client, nil
}

// fakePermissions dá ao portal invoices:read e invoices:write em billing e
// guarda o último pedido.
type fakePermissions struct {
	err  error
	last application.ClientPermissionsRequest
}

func (f *fakePermissions) ResolveForClient(_ context.Context, req application.ClientPermissionsRequest) (domain.Scope, error) {
	f.last = req
	if f.err != nil {
		return domain.Scope{}, f.err
	}
	if req.Audience.String() != billingAPI {
		return domain.Scope{}, domain.ErrInvalidTarget
	}
	held := map[string]bool{"invoices:read": true, "invoices:write": true}
	wanted := req.Requested.Tokens()
	if len(wanted) == 0 {
		for _, scope := range req.Defaults {
			wanted = append(wanted, scope.Permission)
		}
	}
	var granted []string
	for _, permission := range wanted {
		if held[permission] {
			granted = append(granted, permission)
		}
	}
	return domain.NewScope(granted)
}

type fakeTokenIDs struct{ err error }

func (f fakeTokenIDs) NewTokenID() (domain.TokenID, error) {
	if f.err != nil {
		return domain.TokenID{}, f.err
	}
	return domain.ParseTokenID(jtiOne)
}

// fakeOpener "decifra" a chave guardada por storedKey.
type fakeOpener struct{ err error }

func (f fakeOpener) Open(tenantID domain.TenantID, id domain.KeyID, sealed domain.SealedPrivateKey) (application.PrivateKey, error) {
	if f.err != nil {
		return application.PrivateKey{}, f.err
	}
	return application.NewPrivateKey([]byte(tenantID.String() + "|" + id.String() + "|" + string(sealed.Ciphertext()))), nil
}

// fakeSigner devolve um "JWT" com o kid, a chave em claro e o jti, e guarda o
// token assinado.
type fakeSigner struct {
	err    error
	signed domain.AccessToken
	key    application.SignerKey
}

func (f *fakeSigner) Sign(token domain.AccessToken, key application.SignerKey) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.signed, f.key = token, key
	return strings.Join([]string{key.ID.String(), string(key.Private.Encoded()), token.ID.String()}, "."), nil
}

type tokenDeps struct {
	clients     *fakeClients
	permissions *fakePermissions
	keys        *fakeKeys
	ids         fakeTokenIDs
	opener      fakeOpener
	signer      *fakeSigner
	now         time.Time
}

func newTokenDeps(t *testing.T) *tokenDeps {
	t.Helper()
	return &tokenDeps{
		clients:     newFakeClients(),
		permissions: &fakePermissions{},
		keys:        newFakeKeys(storedKey(t, keyOne, fixedTime.Add(-time.Hour)), storedKey(t, keyTwo, fixedTime.Add(time.Hour))),
		signer:      &fakeSigner{},
		now:         fixedTime,
	}
}

func (d *tokenDeps) useCase(t *testing.T) *application.IssueClientCredentialsToken {
	t.Helper()
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	return application.NewIssueClientCredentialsToken(application.ClientCredentialsDeps{
		Tenants:     fakeTenants{},
		Clients:     d.clients,
		Permissions: d.permissions,
		Keys:        d.keys,
		IDs:         d.ids,
		Opener:      d.opener,
		Signer:      d.signer,
		Clock:       &fakeClock{now: d.now},
		IssuerBase:  base,
	})
}

func clientCredentialsInput() application.ClientCredentialsInput {
	return application.ClientCredentialsInput{
		Slug:        "acme",
		Credentials: application.ClientCredentials{ClientID: portalID, Secret: portalSecret},
		Scope:       "invoices:read",
		Resources:   []string{billingAPI},
	}
}

func TestIssueClientCredentialsTokenSignsWithTheActiveKey(t *testing.T) {
	t.Parallel()

	deps := newTokenDeps(t)
	out, err := deps.useCase(t).Execute(t.Context(), clientCredentialsInput())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}

	want := application.TokenOutput{
		AccessToken: keyOne + "." + tenantA + "|" + keyOne + "|cifrada." + jtiOne,
		TokenType:   application.TokenTypeBearer,
		ExpiresIn:   domain.AccessTokenLifetime,
		Scope:       "invoices:read",
	}
	if out != want {
		t.Errorf("Execute = %+v, quer %+v", out, want)
	}
	signed := deps.signer.signed
	if signed.Issuer.String() != acmeIssuerURL || signed.Subject != portalID || signed.ClientID != portalID ||
		signed.Audience.String() != billingAPI || signed.Scope.String() != "invoices:read" || !signed.IssuedAt.Equal(fixedTime) {
		t.Errorf("token assinado = %+v", signed)
	}
	if deps.signer.key.Algorithm != domain.AlgorithmRS256 {
		t.Errorf("algoritmo = %q, quer RS256", deps.signer.key.Algorithm)
	}
}

func TestIssueClientCredentialsTokenAsksAccessForThePermissions(t *testing.T) {
	t.Parallel()

	deps := newTokenDeps(t)
	in := clientCredentialsInput()
	in.Scope = ""
	out, err := deps.useCase(t).Execute(t.Context(), in)
	if err != nil || out.Scope != "invoices:read" {
		t.Fatalf("Execute sem scope = %+v, %v; quer o padrão do client", out, err)
	}
	got := deps.permissions.last
	if got.TenantID.String() != tenantA || got.ClientID != portalID || got.Audience.String() != billingAPI ||
		!got.Requested.IsEmpty() || !reflect.DeepEqual(got.Defaults, deps.clients.client.DefaultScopes) {
		t.Errorf("pedido de permissões = %+v", got)
	}
}

func TestIssueClientCredentialsTokenFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.ClientCredentialsInput, *tokenDeps)
		want   error
	}{
		{"tenant desconhecido", func(in *application.ClientCredentialsInput, _ *tokenDeps) { in.Slug = "globex" }, application.ErrTenantNotFound},
		{"segredo errado", func(in *application.ClientCredentialsInput, _ *tokenDeps) { in.Credentials.Secret = "x" }, application.ErrInvalidClient},
		{"falha ao autenticar", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.clients.err = errBoom }, errBoom},
		{"client sem o grant", func(_ *application.ClientCredentialsInput, d *tokenDeps) {
			d.clients.client.GrantTypes = []string{"authorization_code"}
		}, domain.ErrUnauthorizedClient},
		{"sem resource", func(in *application.ClientCredentialsInput, _ *tokenDeps) { in.Resources = nil }, domain.ErrInvalidTarget},
		{"resource que não é API", func(in *application.ClientCredentialsInput, _ *tokenDeps) {
			in.Resources = []string{"https://payments.acme.com"}
		}, domain.ErrInvalidTarget},
		{"scope malformado", func(in *application.ClientCredentialsInput, _ *tokenDeps) { in.Scope = "a  b" }, domain.ErrInvalidScope},
		{"nenhuma permissão", func(in *application.ClientCredentialsInput, _ *tokenDeps) { in.Scope = "charges:read" }, domain.ErrInvalidScope},
		{"falha nas permissões", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.permissions.err = errBoom }, errBoom},
		{"falha no jti", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.ids.err = errBoom }, errBoom},
		{"tenant sem chave", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.keys = newFakeKeys() }, application.ErrSigningKeyNotFound},
		{"só chave pendente", func(_ *application.ClientCredentialsInput, d *tokenDeps) {
			d.keys = newFakeKeys(storedKey(t, keyTwo, fixedTime.Add(time.Hour)))
		}, application.ErrSigningKeyNotFound},
		{"falha nas chaves", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.keys.readErr = errBoom }, errBoom},
		{"falha ao decifrar", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.opener.err = errBoom }, errBoom},
		{"falha ao assinar", func(_ *application.ClientCredentialsInput, d *tokenDeps) { d.signer.err = errBoom }, errBoom},
	}
	for _, tt := range tests {
		deps := newTokenDeps(t)
		in := clientCredentialsInput()
		tt.change(&in, deps)
		if _, err := deps.useCase(t).Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}

// A primeira chave ativa no instante exato da rotação, com fração de segundo,
// e o iat é truncado no segundo: a chave é escolhida pelo instante real.
func TestIssueClientCredentialsTokenSignsWithAKeyActivatedThisSecond(t *testing.T) {
	t.Parallel()

	deps := newTokenDeps(t)
	activatesAt := fixedTime.Add(300 * time.Millisecond)
	deps.keys = newFakeKeys(storedKey(t, keyOne, activatesAt))
	deps.now = activatesAt.Add(200 * time.Millisecond)
	if _, err := deps.useCase(t).Execute(t.Context(), clientCredentialsInput()); err != nil {
		t.Errorf("Execute logo depois da primeira chave = %v", err)
	}
}

func TestIssueClientCredentialsTokenAuthenticatesBeforeReadingTheRequest(t *testing.T) {
	t.Parallel()

	deps := newTokenDeps(t)
	in := clientCredentialsInput()
	in.Credentials.Secret, in.Resources = "x", nil
	if _, err := deps.useCase(t).Execute(t.Context(), in); !errors.Is(err, application.ErrInvalidClient) {
		t.Errorf("Execute = %v, quer ErrInvalidClient antes de invalid_target", err)
	}
}

func TestClientCredentialsHideTheSecret(t *testing.T) {
	t.Parallel()

	credentials := application.ClientCredentials{ClientID: portalID, Secret: portalSecret}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, credentials); strings.Contains(got, portalSecret) {
			t.Errorf("%s mostrou o segredo: %s", format, got)
		}
	}
}
