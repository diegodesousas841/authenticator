package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	requestOne = "6f1e2d3c-4b5a-4968-8776-655443322110"
	anaID      = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
)

// startedAt é o instante em que os pedidos dos testes começam.
var startedAt = time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)

// opaqueC e opaqueD completam os tokens dos testes: desafio, verificador e
// cookie precisam ser distintos.
const (
	opaqueC = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
	opaqueD = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA"
)

func hashOf(t *testing.T, raw string) domain.TokenHash {
	t.Helper()
	return mustOpaque(t, raw).Hash()
}

func newRequest(t *testing.T) domain.AuthorizationRequest {
	t.Helper()
	id, err := domain.ParseRequestID(requestOne)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	_, _, audience, scope := clientCredentialsParts(t)
	redirect, err := domain.MatchRedirectURI([]string{"https://app.acme.com/cb"}, "https://app.acme.com/cb")
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := domain.ParseCodeChallenge(rfcChallenge, "S256")
	if err != nil {
		t.Fatal(err)
	}
	params := domain.AuthorizationParams{
		ClientID: portalID, RedirectURI: redirect, Scope: scope, Resource: audience, CodeChallenge: challenge,
	}
	return domain.NewAuthorizationRequest(id, tenant, params, hashOf(t, opaqueA), startedAt)
}

func TestNewAuthorizationRequestStartsAndExpires(t *testing.T) {
	t.Parallel()

	req := newRequest(t)
	if req.Stage != domain.StageStarted || !req.ExpiresAt.Equal(startedAt.Add(domain.AuthorizationRequestLifetime)) {
		t.Errorf("pedido = passo %s, vence %s", req.Stage, req.ExpiresAt)
	}
}

func TestLoginThenConsentThenResume(t *testing.T) {
	t.Parallel()

	req := newRequest(t)
	req.AwaitLogin(hashOf(t, opaqueB))
	if err := req.AcceptLogin(hashOf(t, opaqueB), anaID, hashOf(t, opaqueC), startedAt.Add(time.Minute)); err != nil {
		t.Fatalf("AcceptLogin = %v", err)
	}
	if req.UserID != anaID || !req.AuthTime.Equal(startedAt.Add(time.Minute)) || !req.Challenge.IsZero() {
		t.Errorf("depois do login: usuário %q, auth_time %s, desafio zerado %v", req.UserID, req.AuthTime, req.Challenge.IsZero())
	}

	stage, err := req.Resume(hashOf(t, opaqueC), hashOf(t, opaqueA), startedAt.Add(time.Minute))
	if err != nil || stage != domain.StageLoginAccepted || !req.Verifier.IsZero() {
		t.Fatalf("Resume do login = %s, %v", stage, err)
	}
	if _, err := req.Resume(hashOf(t, opaqueC), hashOf(t, opaqueA), startedAt.Add(time.Minute)); err == nil {
		t.Error("o verificador do login serviu duas vezes")
	}

	_, _, _, scope := clientCredentialsParts(t)
	if err := req.AwaitConsent(scope, hashOf(t, opaqueD)); err != nil {
		t.Fatalf("AwaitConsent = %v", err)
	}
	if err := req.AnswerConsent(hashOf(t, opaqueD), true, hashOf(t, opaqueC), startedAt.Add(2*time.Minute)); err != nil {
		t.Fatalf("AnswerConsent = %v", err)
	}
	stage, err = req.Resume(hashOf(t, opaqueC), hashOf(t, opaqueA), startedAt.Add(2*time.Minute))
	if err != nil || stage != domain.StageConsentAnswered || !req.Consented || req.Granted.String() != scope.String() {
		t.Errorf("Resume do consentimento = %s, %v; consentiu %v", stage, err, req.Consented)
	}
}

func TestAuthorizationRequestRejectsWrongTokensAndStages(t *testing.T) {
	t.Parallel()

	later := startedAt.Add(time.Minute)
	tests := []struct {
		name string
		run  func(*domain.AuthorizationRequest) error
		want error
	}{
		{"login com outro desafio", func(r *domain.AuthorizationRequest) error {
			r.AwaitLogin(hashOf(t, opaqueB))
			return r.AcceptLogin(hashOf(t, opaqueC), anaID, hashOf(t, opaqueD), later)
		}, domain.ErrAuthorizationRequestNotFound},
		{"login antes de esperar o login", func(r *domain.AuthorizationRequest) error {
			return r.AcceptLogin(domain.TokenHash{}, anaID, hashOf(t, opaqueD), later)
		}, domain.ErrAuthorizationRequestNotFound},
		{"login vencido", func(r *domain.AuthorizationRequest) error {
			r.AwaitLogin(hashOf(t, opaqueB))
			return r.AcceptLogin(hashOf(t, opaqueB), anaID, hashOf(t, opaqueD), startedAt.Add(domain.AuthorizationRequestLifetime))
		}, domain.ErrAuthorizationRequestExpired},
		{"consentimento com o desafio do login", func(r *domain.AuthorizationRequest) error {
			r.AwaitLogin(hashOf(t, opaqueB))
			return r.AnswerConsent(hashOf(t, opaqueB), true, hashOf(t, opaqueD), later)
		}, domain.ErrAuthorizationRequestNotFound},
		{"volta sem verificador emitido", func(r *domain.AuthorizationRequest) error {
			r.AwaitLogin(hashOf(t, opaqueB))
			_, err := r.Resume(domain.TokenHash{}, hashOf(t, opaqueA), later)
			return err
		}, domain.ErrAuthorizationRequestNotFound},
		{"volta em outro navegador", func(r *domain.AuthorizationRequest) error {
			r.AwaitLogin(hashOf(t, opaqueB))
			if err := r.AcceptLogin(hashOf(t, opaqueB), anaID, hashOf(t, opaqueC), later); err != nil {
				return err
			}
			_, err := r.Resume(hashOf(t, opaqueC), hashOf(t, opaqueD), later)
			return err
		}, domain.ErrAuthorizationRequestNotFound},
	}
	for _, tt := range tests {
		req := newRequest(t)
		if err := tt.run(&req); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, quer %v", tt.name, err, tt.want)
		}
	}
}

func TestAwaitConsentNeedsAUser(t *testing.T) {
	t.Parallel()

	req := newRequest(t)
	if err := req.AwaitConsent(domain.Scope{}, hashOf(t, opaqueB)); err == nil {
		t.Error("AwaitConsent aceitou um pedido sem usuário")
	}
	req.Authenticate(anaID, startedAt)
	if err := req.AwaitConsent(domain.Scope{}, hashOf(t, opaqueB)); err != nil || req.Stage != domain.StageConsent {
		t.Errorf("AwaitConsent com sessão = %v, passo %s", err, req.Stage)
	}
}

func TestParseRequestIDAcceptsOnlyCanonicalUUID(t *testing.T) {
	t.Parallel()

	if _, err := domain.ParseRequestID("x"); !errors.Is(err, domain.ErrInvalidRequestID) {
		t.Errorf("ParseRequestID(x) = %v, quer ErrInvalidRequestID", err)
	}
}

func TestAwaitingChecksStageChallengeAndExpiry(t *testing.T) {
	t.Parallel()

	req := newRequest(t)
	req.AwaitLogin(hashOf(t, opaqueB))
	if err := req.Awaiting(domain.StageLogin, hashOf(t, opaqueB), startedAt); err != nil {
		t.Errorf("Awaiting certo = %v", err)
	}
	tests := []struct {
		stage     domain.AuthorizationStage
		challenge string
		at        time.Time
		want      error
	}{
		{domain.StageConsent, opaqueB, startedAt, domain.ErrAuthorizationRequestNotFound},
		{domain.StageLogin, opaqueC, startedAt, domain.ErrAuthorizationRequestNotFound},
		{domain.StageLogin, opaqueB, startedAt.Add(domain.AuthorizationRequestLifetime), domain.ErrAuthorizationRequestExpired},
	}
	for _, tt := range tests {
		if err := req.Awaiting(tt.stage, hashOf(t, tt.challenge), tt.at); !errors.Is(err, tt.want) {
			t.Errorf("Awaiting(%s, %s) = %v, quer %v", tt.stage, tt.at, err, tt.want)
		}
	}
}
