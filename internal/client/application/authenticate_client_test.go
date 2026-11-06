package application_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func authenticate(clients *fakeClients, now time.Time) *application.AuthenticateClient {
	return application.NewAuthenticateClient(clients, &fakeHasher{}, fakeClock{now})
}

// rotatedPortal é o Portal com issued(2) como atual e issued(1) valendo até
// fixedTime + 24h.
func rotatedPortal(t *testing.T) domain.Client {
	t.Helper()

	client := newClient(t, tenantA, portalID, "Portal")
	hash, err := domain.ParseSecretHash(fakeHash(issued(2)))
	if err != nil {
		t.Fatalf("ParseSecretHash: %v", err)
	}
	if err := client.RotateSecret(hash, fixedTime, 24*time.Hour); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	return client
}

func TestAuthenticateClientAcceptsCurrentAndPreviousSecret(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(rotatedPortal(t))
	for _, secret := range []string{issued(2), issued(1)} {
		out, err := authenticate(clients, later).Execute(t.Context(),
			application.AuthenticateClientInput{TenantID: tenantA, ClientID: portalID, Secret: secret})
		if err != nil || out.ID != portalID {
			t.Errorf("Execute com %s no período de graça = %+v, %v; quer o Portal", secret, out, err)
		}
	}
}

func TestAuthenticateClientRejectsPreviousSecretAfterGrace(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(rotatedPortal(t))
	_, err := authenticate(clients, fixedTime.Add(24*time.Hour)).Execute(t.Context(),
		application.AuthenticateClientInput{TenantID: tenantA, ClientID: portalID, Secret: issued(1)})
	if !errors.Is(err, application.ErrInvalidClient) {
		t.Errorf("Execute com o segredo anterior vencido = %v, quer ErrInvalidClient", err)
	}
}

// Client inexistente, de outro tenant, public, malformado e segredo errado
// devolvem o mesmo erro, com a mesma mensagem, e nada que identifique o
// segredo apresentado.
func TestAuthenticateClientRejectsBadCredentialsAlike(t *testing.T) {
	t.Parallel()

	tests := map[string]application.AuthenticateClientInput{
		"segredo errado":     {TenantID: tenantA, ClientID: portalID, Secret: issued(9)},
		"client inexistente": {TenantID: tenantA, ClientID: batchID, Secret: issued(1)},
		"outro tenant":       {TenantID: tenantB, ClientID: portalID, Secret: issued(1)},
		"client public":      {TenantID: tenantA, ClientID: spaID, Secret: issued(1)},
		"client_id inválido": {TenantID: tenantA, ClientID: "portal", Secret: issued(1)},
		"segredo vazio":      {TenantID: tenantA, ClientID: portalID, Secret: ""},
	}
	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"), newPublicClient(t, tenantA, spaID))
	messages := map[string]bool{}
	for name, in := range tests {
		_, err := authenticate(clients, later).Execute(t.Context(), in)
		if !errors.Is(err, application.ErrInvalidClient) {
			t.Errorf("%s: Execute = %v, quer ErrInvalidClient", name, err)
			continue
		}
		if in.Secret != "" && strings.Contains(err.Error(), in.Secret) {
			t.Errorf("%s: o erro repete o segredo: %v", name, err)
		}
		messages[strings.ReplaceAll(err.Error(), tenantB, tenantA)] = true
	}
	if len(messages) != 1 {
		t.Errorf("mensagens diferentes revelam o motivo: %v", messages)
	}
}

func TestAuthenticateClientRejectsMalformedTenant(t *testing.T) {
	t.Parallel()

	_, err := authenticate(newFakeClients(), later).Execute(t.Context(),
		application.AuthenticateClientInput{TenantID: "acme", ClientID: portalID, Secret: issued(1)})
	if !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Execute = %v, quer ErrTenantNotFound", err)
	}
}
