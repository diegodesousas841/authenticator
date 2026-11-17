package application_test

import (
	"context"
	"fmt"
	"net/url"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	spaID       = "c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f"
	requestOne  = "6f1e2d3c-4b5a-4968-8776-655443322110"
	spaCallback = "https://app.acme.com/callback"
	// rfcChallenge é o desafio do apêndice B do RFC 7636.
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// opaque é o n-ésimo token que o fakeOpaqueTokens gera.
func opaque(n int) string {
	return fmt.Sprintf("%043d", n)
}

func opaqueHash(t *testing.T, n int) domain.TokenHash {
	t.Helper()
	token, ok := domain.ParseOpaqueToken(opaque(n))
	if !ok {
		t.Fatalf("token %d malformado", n)
	}
	return token.Hash()
}

// fakeOpaqueTokens gera opaque(1), opaque(2), ...
type fakeOpaqueTokens struct {
	next int
	err  error
}

func (f *fakeOpaqueTokens) NewOpaqueToken() (domain.OpaqueToken, error) {
	if f.err != nil {
		return domain.OpaqueToken{}, f.err
	}
	f.next++
	token, _ := domain.ParseOpaqueToken(opaque(f.next))
	return token, nil
}

type fakeRequestIDs struct{}

func (fakeRequestIDs) NewRequestID() (domain.RequestID, error) {
	return domain.ParseRequestID(requestOne)
}

// fakeDirectory conhece só a SPA, um client public do tenantA.
type fakeDirectory struct {
	client application.ClientInfo
}

func newFakeDirectory() *fakeDirectory {
	read := application.ClientScope{APIID: billingAPIID, Permission: "invoices:read"}
	write := application.ClientScope{APIID: billingAPIID, Permission: "invoices:write"}
	return &fakeDirectory{client: application.ClientInfo{
		ID: spaID, Name: "SPA", Type: application.ClientTypePublic,
		GrantTypes: []string{"authorization_code"}, RedirectURIs: []string{spaCallback},
		AllowedScopes: []application.ClientScope{read, write}, DefaultScopes: []application.ClientScope{read},
	}}
}

func (f *fakeDirectory) Find(_ context.Context, tenantID domain.TenantID, clientID string) (application.ClientInfo, error) {
	if tenantID.String() != tenantA || clientID != f.client.ID {
		return application.ClientInfo{}, application.ErrInvalidClient
	}
	return f.client, nil
}

// fakeRequests guarda pedidos em memória.
type fakeRequests struct {
	byID map[string]domain.AuthorizationRequest
	err  error
}

func newFakeRequests() *fakeRequests {
	return &fakeRequests{byID: map[string]domain.AuthorizationRequest{}}
}

func (f *fakeRequests) Create(_ context.Context, req domain.AuthorizationRequest) error {
	if f.err != nil {
		return f.err
	}
	f.byID[req.ID.String()] = req
	return nil
}

func (f *fakeRequests) only(t *testing.T) domain.AuthorizationRequest {
	t.Helper()
	if len(f.byID) != 1 {
		t.Fatalf("%d pedidos gravados, quer 1", len(f.byID))
	}
	return f.byID[requestOne]
}

// authorizeDeps são as portas do fluxo, já ligadas aos fakes.
type authorizeDeps struct {
	directory *fakeDirectory
	requests  *fakeRequests
	tokens    *fakeOpaqueTokens
	clock     *fakeClock
}

func newAuthorizeDeps() *authorizeDeps {
	return &authorizeDeps{
		directory: newFakeDirectory(),
		requests:  newFakeRequests(),
		tokens:    &fakeOpaqueTokens{},
		clock:     &fakeClock{now: fixedTime},
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (d *authorizeDeps) deps(t *testing.T) application.AuthorizeDeps {
	t.Helper()
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	return application.AuthorizeDeps{
		Tenants: fakeTenants{}, Clients: d.directory, Requests: d.requests, Tokens: d.tokens, IDs: fakeRequestIDs{},
		Clock: d.clock, IssuerBase: base,
		Frontend: application.FrontendURLs{
			Login:   mustURL(t, "https://login.acme.com/login?lang=pt"),
			Consent: mustURL(t, "https://login.acme.com/consent"),
		},
	}
}

// query lê a query de raw, que precisa começar por prefix.
func query(t *testing.T, raw, prefix string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Scheme + "://" + u.Host + u.Path; got != prefix {
		t.Fatalf("redirecionou para %s, quer %s", raw, prefix)
	}
	return u.Query()
}
