package postgres_test

import (
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
)

func TestLoginSessionsCreateFindAndPurge(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	sessions := oauthpg.NewLoginSessions(pool)
	first := domain.NewLoginSession(hashOf(t, '1'), mustTenantID(t, tenantA), anaID, createdAt)
	if err := sessions.Create(t.Context(), first); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := sessions.Find(t.Context(), first.TenantID, first.Hash)
	if err != nil || !reflect.DeepEqual(got, first) {
		t.Errorf("Find = %+v, %v\nquer %+v", got, err, first)
	}
	if _, err := sessions.Find(t.Context(), mustTenantID(t, tenantB), first.Hash); !errors.Is(err, application.ErrLoginSessionNotFound) {
		t.Errorf("outro tenant achou a sessão: %v", err)
	}

	later := domain.NewLoginSession(hashOf(t, '2'), first.TenantID, anaID, createdAt.Add(domain.SessionLifetime))
	if err := sessions.Create(t.Context(), later); err != nil {
		t.Fatal(err)
	}
	if count := countAll(t, pool, tenantA, "login_sessions"); count != 1 {
		t.Errorf("%d sessões depois de uma vencer, quer 1", count)
	}
}

func TestConsentsSaveOverwritesTheSameUserClientAndAPI(t *testing.T) {
	t.Parallel()

	consents := oauthpg.NewConsents(migratedAppPool(t))
	params := mustParams(t)
	read, err := domain.ParseScope("invoices:read")
	if err != nil {
		t.Fatal(err)
	}
	consent := domain.Consent{TenantID: mustTenantID(t, tenantA), UserID: anaID, ClientID: spaID, Resource: params.Resource, Scope: read, UpdatedAt: createdAt}
	if _, err := consents.Find(t.Context(), consent.TenantID, anaID, spaID, params.Resource); !errors.Is(err, application.ErrConsentNotFound) {
		t.Errorf("Find antes de gravar = %v, quer ErrConsentNotFound", err)
	}
	if err := consents.Save(t.Context(), consent); err != nil {
		t.Fatalf("Save: %v", err)
	}
	merged := consent.Including(params.Scope, createdAt.Add(time.Hour))
	if err := consents.Save(t.Context(), merged); err != nil {
		t.Fatalf("Save por cima: %v", err)
	}
	got, err := consents.Find(t.Context(), consent.TenantID, anaID, spaID, params.Resource)
	if err != nil || !reflect.DeepEqual(got, merged) {
		t.Errorf("Find = %+v, %v\nquer %+v", got, err, merged)
	}
}

func newCode(t *testing.T) domain.AuthorizationCode {
	t.Helper()
	req := newRequest(t, tenantA, requestOne, createdAt)
	req.Authenticate(anaID, createdAt)
	if err := req.AwaitConsent(mustParams(t).Scope, hashOf(t, '5')); err != nil {
		t.Fatal(err)
	}
	code, err := domain.IssueCode(req, hashOf(t, '6'), createdAt)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestAuthorizationCodesComeOutOnlyOnce(t *testing.T) {
	t.Parallel()

	codes := oauthpg.NewAuthorizationCodes(migratedAppPool(t))
	code := newCode(t)
	if err := codes.Create(t.Context(), code); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := codes.Consume(t.Context(), mustTenantID(t, tenantB), code.Hash); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("outro tenant resgatou o código: %v", err)
	}

	var wg sync.WaitGroup
	results := make([]error, 2)
	var got domain.AuthorizationCode
	for i := range results {
		wg.Go(func() {
			consumed, err := codes.Consume(t.Context(), code.TenantID, code.Hash)
			if err == nil {
				got = consumed
			}
			results[i] = err
		})
	}
	wg.Wait()
	if (results[0] == nil) == (results[1] == nil) {
		t.Fatalf("duas trocas simultâneas = %v e %v, quer uma só", results[0], results[1])
	}
	if !reflect.DeepEqual(got, code) {
		t.Errorf("Consume = %+v\nquer %+v", got, code)
	}
}
