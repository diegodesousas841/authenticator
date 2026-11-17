package postgres_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
)

const (
	requestOne = "6f1e2d3c-4b5a-4968-8776-655443322110"
	requestTwo = "6f1e2d3c-4b5a-4968-8776-655443322111"
	spaID      = "c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f"
	anaID      = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
	// rfcChallenge é o desafio do apêndice B do RFC 7636.
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// hashOf é o hash do token opaco feito do dígito d repetido.
func hashOf(t *testing.T, d byte) domain.TokenHash {
	t.Helper()
	raw := make([]byte, 43)
	for i := range raw {
		raw[i] = d
	}
	token, ok := domain.ParseOpaqueToken(string(raw))
	if !ok {
		t.Fatalf("token %q malformado", raw)
	}
	return token.Hash()
}

func mustParams(t *testing.T) domain.AuthorizationParams {
	t.Helper()
	redirect, err := domain.MatchRedirectURI([]string{"com.acme.app:/cb"}, "com.acme.app:/cb")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := domain.ParseScope("invoices:read invoices:write")
	if err != nil {
		t.Fatal(err)
	}
	resource, err := domain.ParseResource([]string{"https://billing.acme.com"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := domain.ParseState("x y")
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := domain.ParseCodeChallenge(rfcChallenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := domain.ParseNonce("n-0S6 x")
	if err != nil {
		t.Fatal(err)
	}
	return domain.AuthorizationParams{
		ClientID: spaID, RedirectURI: redirect, Scope: scope, Resource: resource, State: state, CodeChallenge: challenge, Nonce: nonce,
	}
}

// newRequest é um pedido do tenant que espera o login com o desafio de '2'.
func newRequest(t *testing.T, tenant, id string, at time.Time) domain.AuthorizationRequest {
	t.Helper()
	rid, err := domain.ParseRequestID(id)
	if err != nil {
		t.Fatal(err)
	}
	req := domain.NewAuthorizationRequest(rid, mustTenantID(t, tenant), mustParams(t), hashOf(t, '1'), at)
	req.AwaitLogin(hashOf(t, '2'))
	return req
}

func TestAuthorizationRequestsRoundTripEveryField(t *testing.T) {
	t.Parallel()

	requests := oauthpg.NewAuthorizationRequests(migratedAppPool(t))
	req := newRequest(t, tenantA, requestOne, createdAt)
	if err := requests.Create(t.Context(), req); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := requests.FindByChallenge(t.Context(), mustTenantID(t, tenantA), hashOf(t, '2'))
	if err != nil || !reflect.DeepEqual(got, req) {
		t.Fatalf("FindByChallenge = %+v, %v\nquer %+v", got, err, req)
	}

	if err := req.AcceptLogin(hashOf(t, '2'), anaID, hashOf(t, '3'), createdAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := requests.Update(t.Context(), req, domain.StageLogin); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got, err = requests.FindByVerifier(t.Context(), mustTenantID(t, tenantA), hashOf(t, '3'))
	if err != nil || !reflect.DeepEqual(got, req) {
		t.Errorf("FindByVerifier = %+v, %v\nquer %+v", got, err, req)
	}
	if _, err := requests.FindByChallenge(t.Context(), mustTenantID(t, tenantA), hashOf(t, '2')); !errors.Is(err, domain.ErrAuthorizationRequestNotFound) {
		t.Errorf("o desafio consumido ainda acha o pedido: %v", err)
	}
}

func TestAuthorizationRequestsUpdateAndCompleteOnlyFromTheExpectedStage(t *testing.T) {
	t.Parallel()

	requests := oauthpg.NewAuthorizationRequests(migratedAppPool(t))
	req := newRequest(t, tenantA, requestOne, createdAt)
	if err := requests.Create(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if err := requests.Update(t.Context(), req, domain.StageConsent); !errors.Is(err, domain.ErrAuthorizationRequestNotFound) {
		t.Errorf("Update de outro passo = %v, quer ErrAuthorizationRequestNotFound", err)
	}
	if err := requests.Complete(t.Context(), req.TenantID, req.ID, domain.StageConsent); !errors.Is(err, domain.ErrAuthorizationRequestNotFound) {
		t.Errorf("Complete de outro passo = %v, quer ErrAuthorizationRequestNotFound", err)
	}
	if err := requests.Complete(t.Context(), req.TenantID, req.ID, domain.StageLogin); err != nil {
		t.Errorf("Complete = %v", err)
	}
	if err := requests.Complete(t.Context(), req.TenantID, req.ID, domain.StageLogin); !errors.Is(err, domain.ErrAuthorizationRequestNotFound) {
		t.Errorf("Complete duas vezes = %v, quer ErrAuthorizationRequestNotFound", err)
	}
}

func TestAuthorizationRequestsPurgeExpiredOnCreate(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	requests := oauthpg.NewAuthorizationRequests(pool)
	if err := requests.Create(t.Context(), newRequest(t, tenantA, requestOne, createdAt)); err != nil {
		t.Fatal(err)
	}
	later := newRequest(t, tenantA, requestTwo, createdAt.Add(domain.AuthorizationRequestLifetime))
	later.AwaitLogin(hashOf(t, '4'))
	if err := requests.Create(t.Context(), later); err != nil {
		t.Fatal(err)
	}
	if count := countAll(t, pool, tenantA, "authorization_requests"); count != 1 {
		t.Errorf("%d pedidos depois de um vencer, quer 1", count)
	}
}

func TestAuthorizationRequestsAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	requests := oauthpg.NewAuthorizationRequests(migratedAppPool(t))
	if err := requests.Create(t.Context(), newRequest(t, tenantA, requestOne, createdAt)); err != nil {
		t.Fatal(err)
	}
	if _, err := requests.FindByChallenge(t.Context(), mustTenantID(t, tenantB), hashOf(t, '2')); !errors.Is(err, domain.ErrAuthorizationRequestNotFound) {
		t.Errorf("outro tenant achou o pedido: %v", err)
	}
}
