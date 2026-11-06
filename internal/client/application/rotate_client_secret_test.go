package application_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func rotate(clients *fakeClients, secrets *fakeSecrets, hasher *fakeHasher, now time.Time) *application.RotateClientSecret {
	return application.NewRotateClientSecret(clients, secrets, hasher, fakeClock{now})
}

// O portal foi criado com issued(1); a rotação entrega issued(2).
func TestRotateClientSecretKeepsPreviousForDefaultGrace(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	out, err := rotate(clients, &fakeSecrets{issued: 1}, &fakeHasher{}, later).
		Execute(t.Context(), application.RotateClientSecretInput{TenantID: tenantA, ID: portalID})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Secret != issued(2) || !out.PreviousSecretExpiresAt.Equal(later.Add(domain.DefaultSecretGrace)) {
		t.Errorf("Execute = %+v, quer o segredo %s e o anterior valendo por 24h", out, issued(2))
	}
	if got := savedHashes(t, clients, later); !slices.Equal(got, []string{fakeHash(issued(2)), fakeHash(issued(1))}) {
		t.Errorf("segredos válidos gravados = %v, quer o novo e o anterior", got)
	}
}

func TestRotateClientSecretWithZeroGraceRevokesPrevious(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	zero := time.Duration(0)
	out, err := rotate(clients, &fakeSecrets{issued: 1}, &fakeHasher{}, later).
		Execute(t.Context(), application.RotateClientSecretInput{TenantID: tenantA, ID: portalID, Grace: &zero})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !out.PreviousSecretExpiresAt.IsZero() {
		t.Errorf("PreviousSecretExpiresAt = %s, quer zero", out.PreviousSecretExpiresAt)
	}
	if got := savedHashes(t, clients, later); !slices.Equal(got, []string{fakeHash(issued(2))}) {
		t.Errorf("segredos válidos gravados = %v, quer só o novo", got)
	}
}

// Rotacionar no mesmo instante da última gravação ainda é mudança: o segredo
// entregue tem de ficar gravado.
func TestRotateClientSecretAtSameInstantStillSaves(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	out, err := rotate(clients, &fakeSecrets{issued: 1}, &fakeHasher{}, fixedTime).
		Execute(t.Context(), application.RotateClientSecretInput{TenantID: tenantA, ID: portalID})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := savedHashes(t, clients, fixedTime); len(got) == 0 || got[0] != fakeHash(out.Secret) {
		t.Errorf("segredos gravados = %v, quer o entregue (%s) primeiro", got, out.Secret)
	}
}

func TestRotateClientSecretRejectsInvalidRequest(t *testing.T) {
	t.Parallel()

	tooLong := domain.MaxSecretGrace + time.Second
	tests := []struct {
		in   application.RotateClientSecretInput
		want error
	}{
		{application.RotateClientSecretInput{TenantID: tenantA, ID: spaID}, domain.ErrPublicClientSecret},
		{application.RotateClientSecretInput{TenantID: tenantA, ID: portalID, Grace: &tooLong}, domain.ErrInvalidSecretGrace},
		{application.RotateClientSecretInput{TenantID: tenantB, ID: portalID}, application.ErrClientNotFound},
		{application.RotateClientSecretInput{TenantID: tenantA, ID: "portal"}, application.ErrClientNotFound},
	}
	for _, tt := range tests {
		clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"), newPublicClient(t, tenantA, spaID))
		if _, err := rotate(clients, &fakeSecrets{issued: 1}, &fakeHasher{}, later).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
		if clients.writes != 0 {
			t.Errorf("Execute com %v gravou %d vezes, quer nenhuma", tt.want, clients.writes)
		}
	}
}

// Duas rotações simultâneas: a segunda a gravar não pode apagar o segredo que
// a primeira entregou.
func TestRotateClientSecretDoesNotOverwriteConcurrentRotation(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	clients.afterFind = func() {
		clients.clients[0].UpdatedAt = fixedTime.Add(time.Minute)
	}
	_, err := rotate(clients, &fakeSecrets{issued: 1}, &fakeHasher{}, later).
		Execute(t.Context(), application.RotateClientSecretInput{TenantID: tenantA, ID: portalID})
	if !errors.Is(err, application.ErrClientConflict) {
		t.Errorf("Execute = %v, quer ErrClientConflict", err)
	}
}

func TestRotateClientSecretFailsWhenDependencyFails(t *testing.T) {
	t.Parallel()

	for name, deps := range map[string]struct {
		secrets *fakeSecrets
		hasher  *fakeHasher
	}{
		"segredo": {&fakeSecrets{err: errBoom}, &fakeHasher{}},
		"hash":    {&fakeSecrets{issued: 1}, &fakeHasher{err: errBoom}},
	} {
		clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
		_, err := rotate(clients, deps.secrets, deps.hasher, later).
			Execute(t.Context(), application.RotateClientSecretInput{TenantID: tenantA, ID: portalID})
		if !errors.Is(err, errBoom) || clients.writes != 0 {
			t.Errorf("falha no %s: Execute = %v com %d gravações, quer o erro sem gravar", name, err, clients.writes)
		}
	}
}

func savedHashes(t *testing.T, clients *fakeClients, now time.Time) []string {
	t.Helper()

	var out []string
	for _, hash := range clients.saved(t, portalID).ValidSecrets(now) {
		out = append(out, hash.Encoded())
	}
	return out
}
