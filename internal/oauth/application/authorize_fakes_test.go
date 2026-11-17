package application_test

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	anaID       = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
	spaID       = "c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f"
	requestOne  = "6f1e2d3c-4b5a-4968-8776-655443322110"
	spaCallback = "https://app.acme.com/callback"
	// rfcChallenge e rfcVerifier são o par do apêndice B do RFC 7636.
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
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

// fakeUserPermissions dá a ana invoices:read em billing e guarda o pedido.
type fakeUserPermissions struct {
	held []string
	err  error
	last application.UserPermissionsRequest
}

func (f *fakeUserPermissions) ResolveForUser(_ context.Context, req application.UserPermissionsRequest) (domain.Scope, error) {
	f.last = req
	if f.err != nil {
		return domain.Scope{}, f.err
	}
	if req.Audience.String() != billingAPI {
		return domain.Scope{}, domain.ErrInvalidTarget
	}
	return domain.NewScope(f.held)
}

// fakeRequests guarda pedidos em memória, com a conferência de passo do
// banco.
type fakeRequests struct {
	byID      map[string]domain.AuthorizationRequest
	completed []string
	err       error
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

func (f *fakeRequests) Update(_ context.Context, req domain.AuthorizationRequest, expected domain.AuthorizationStage) error {
	if f.err != nil {
		return f.err
	}
	stored, ok := f.byID[req.ID.String()]
	if !ok || stored.Stage != expected {
		return domain.ErrAuthorizationRequestNotFound
	}
	f.byID[req.ID.String()] = req
	return nil
}

func (f *fakeRequests) Complete(_ context.Context, _ domain.TenantID, id domain.RequestID, expected domain.AuthorizationStage) error {
	stored, ok := f.byID[id.String()]
	if !ok || stored.Stage != expected {
		return domain.ErrAuthorizationRequestNotFound
	}
	delete(f.byID, id.String())
	f.completed = append(f.completed, id.String())
	return nil
}

func (f *fakeRequests) FindByChallenge(_ context.Context, _ domain.TenantID, challenge domain.TokenHash) (domain.AuthorizationRequest, error) {
	for _, req := range f.byID {
		if req.Challenge.Matches(challenge) {
			return req, nil
		}
	}
	return domain.AuthorizationRequest{}, domain.ErrAuthorizationRequestNotFound
}

func (f *fakeRequests) FindByVerifier(_ context.Context, _ domain.TenantID, verifier domain.TokenHash) (domain.AuthorizationRequest, error) {
	for _, req := range f.byID {
		if req.Verifier.Matches(verifier) {
			return req, nil
		}
	}
	return domain.AuthorizationRequest{}, domain.ErrAuthorizationRequestNotFound
}

func (f *fakeRequests) only(t *testing.T) domain.AuthorizationRequest {
	t.Helper()
	if len(f.byID) != 1 {
		t.Fatalf("%d pedidos gravados, quer 1", len(f.byID))
	}
	return f.byID[requestOne]
}

// fakeSessions guarda sessões pelo hash do cookie.
type fakeSessions struct {
	byHash map[domain.TokenHash]domain.LoginSession
}

func newFakeSessions() *fakeSessions {
	return &fakeSessions{byHash: map[domain.TokenHash]domain.LoginSession{}}
}

func (f *fakeSessions) Create(_ context.Context, session domain.LoginSession) error {
	f.byHash[session.Hash] = session
	return nil
}

func (f *fakeSessions) Find(_ context.Context, _ domain.TenantID, hash domain.TokenHash) (domain.LoginSession, error) {
	session, ok := f.byHash[hash]
	if !ok {
		return domain.LoginSession{}, application.ErrLoginSessionNotFound
	}
	return session, nil
}

// withSession abre uma sessão de ana com o cookie opaque(n), que vence em
// expiresAt.
func (f *fakeSessions) withSession(t *testing.T, n int, authTime time.Time) {
	t.Helper()
	tenant, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	f.byHash[opaqueHash(t, n)] = domain.NewLoginSession(opaqueHash(t, n), tenant, anaID, authTime)
}

// fakeConsents guarda consentimentos por usuário, client e API.
type fakeConsents struct {
	byKey map[string]domain.Consent
}

func newFakeConsents() *fakeConsents {
	return &fakeConsents{byKey: map[string]domain.Consent{}}
}

func consentKey(userID, clientID string, resource domain.Resource) string {
	return userID + "|" + clientID + "|" + resource.String()
}

func (f *fakeConsents) Find(_ context.Context, _ domain.TenantID, userID, clientID string, resource domain.Resource) (domain.Consent, error) {
	consent, ok := f.byKey[consentKey(userID, clientID, resource)]
	if !ok {
		return domain.Consent{}, application.ErrConsentNotFound
	}
	return consent, nil
}

func (f *fakeConsents) Save(_ context.Context, consent domain.Consent) error {
	f.byKey[consentKey(consent.UserID, consent.ClientID, consent.Resource)] = consent
	return nil
}

// approve registra que ana aprovou scope para a SPA em billing.
func (f *fakeConsents) approve(t *testing.T, scope string) {
	t.Helper()
	resource, err := domain.ParseResource([]string{billingAPI})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := domain.ParseScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	f.byKey[consentKey(anaID, spaID, resource)] = domain.Consent{UserID: anaID, ClientID: spaID, Resource: resource, Scope: approved}
}

// fakeCodes guarda códigos pelo hash.
type fakeCodes struct {
	byHash map[domain.TokenHash]domain.AuthorizationCode
}

func newFakeCodes() *fakeCodes {
	return &fakeCodes{byHash: map[domain.TokenHash]domain.AuthorizationCode{}}
}

func (f *fakeCodes) Create(_ context.Context, code domain.AuthorizationCode) error {
	f.byHash[code.Hash] = code
	return nil
}

func (f *fakeCodes) Consume(_ context.Context, _ domain.TenantID, hash domain.TokenHash) (domain.AuthorizationCode, error) {
	code, ok := f.byHash[hash]
	if !ok {
		return domain.AuthorizationCode{}, domain.ErrInvalidGrant
	}
	delete(f.byHash, hash)
	return code, nil
}

// authorizeDeps são as portas do fluxo, já ligadas aos fakes.
type authorizeDeps struct {
	directory   *fakeDirectory
	permissions *fakeUserPermissions
	requests    *fakeRequests
	sessions    *fakeSessions
	consents    *fakeConsents
	codes       *fakeCodes
	tokens      *fakeOpaqueTokens
	clock       *fakeClock
}

func newAuthorizeDeps() *authorizeDeps {
	return &authorizeDeps{
		directory:   newFakeDirectory(),
		permissions: &fakeUserPermissions{held: []string{"invoices:read"}},
		requests:    newFakeRequests(),
		sessions:    newFakeSessions(),
		consents:    newFakeConsents(),
		codes:       newFakeCodes(),
		tokens:      &fakeOpaqueTokens{},
		clock:       &fakeClock{now: fixedTime},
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
		Tenants: fakeTenants{}, Clients: d.directory, Permissions: d.permissions, Requests: d.requests,
		Sessions: d.sessions, Consents: d.consents, Codes: d.codes, Tokens: d.tokens, IDs: fakeRequestIDs{},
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
