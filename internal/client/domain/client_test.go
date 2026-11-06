package domain_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

var createdAt = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

func TestNewClientConfidentialStartsWithOneSecret(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	if got := validHashes(client, createdAt); !slices.Equal(got, []string{"hash-1"}) {
		t.Errorf("segredos válidos = %v, quer [hash-1]", got)
	}
	if !client.CreatedAt.Equal(createdAt) || !client.UpdatedAt.Equal(createdAt) {
		t.Errorf("CreatedAt, UpdatedAt = %s, %s; quer os dois %s", client.CreatedAt, client.UpdatedAt, createdAt)
	}
}

func TestNewClientEnforcesSecretByType(t *testing.T) {
	t.Parallel()

	public := settings(t, "public", []string{"authorization_code"}, []string{callback})
	if _, err := domain.NewClient(id(t), tenant(t), name(t, "SPA"), public, mustHash(t, "hash-1"), createdAt); !errors.Is(err, domain.ErrPublicClientSecret) {
		t.Errorf("NewClient public com segredo = %v, quer ErrPublicClientSecret", err)
	}
	if client, err := domain.NewClient(id(t), tenant(t), name(t, "SPA"), public, domain.SecretHash{}, createdAt); err != nil || len(validHashes(client, createdAt)) != 0 {
		t.Errorf("NewClient public sem segredo = %v; quer sem segredos", err)
	}

	confidential := settings(t, "confidential", []string{"client_credentials"}, nil)
	if _, err := domain.NewClient(id(t), tenant(t), name(t, "Batch"), confidential, domain.SecretHash{}, createdAt); !errors.Is(err, domain.ErrSecretRequired) {
		t.Errorf("NewClient confidential sem segredo = %v, quer ErrSecretRequired", err)
	}
}

func TestUpdateChangesNameAndRedirectURIs(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	later := createdAt.Add(time.Hour)
	uris := redirectURIs(t, "https://novo.acme.com/callback")
	if err := client.Update(name(t, "Portal"), uris, later); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if client.Name.String() != "Portal" || !slices.Equal(client.Settings.RedirectURIs, uris) || !client.UpdatedAt.Equal(later) {
		t.Errorf("depois de Update = %+v, quer Portal, a URI nova e UpdatedAt %s", client, later)
	}
}

// Sem mudança, Update não toca UpdatedAt, como as mudanças de status do tenant.
func TestUpdateWithoutChangesKeepsUpdatedAt(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	if err := client.Update(client.Name, client.Settings.RedirectURIs, createdAt.Add(time.Hour)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !client.UpdatedAt.Equal(createdAt) {
		t.Errorf("UpdatedAt = %s, quer %s", client.UpdatedAt, createdAt)
	}
}

// As URIs novas passam de novo pelas regras das Settings.
func TestUpdateRevalidatesSettings(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	before := client
	if err := client.Update(name(t, "Portal"), nil, createdAt.Add(time.Hour)); !errors.Is(err, domain.ErrRedirectURIRequired) {
		t.Errorf("Update sem URI com authorization_code = %v, quer ErrRedirectURIRequired", err)
	}
	if client.Name != before.Name || !client.UpdatedAt.Equal(before.UpdatedAt) {
		t.Errorf("Update recusado mudou o client: %+v", client)
	}
}

func TestRotateSecretKeepsPreviousDuringGrace(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	rotatedAt := createdAt.Add(time.Hour)
	if err := client.RotateSecret(mustHash(t, "hash-2"), rotatedAt, 24*time.Hour); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}

	if got := validHashes(client, rotatedAt.Add(23*time.Hour)); !slices.Equal(got, []string{"hash-2", "hash-1"}) {
		t.Errorf("segredos válidos no período de graça = %v, quer [hash-2 hash-1]", got)
	}
	if got := validHashes(client, rotatedAt.Add(24*time.Hour)); !slices.Equal(got, []string{"hash-2"}) {
		t.Errorf("segredos válidos depois do período = %v, quer [hash-2]", got)
	}
	if !client.UpdatedAt.Equal(rotatedAt) {
		t.Errorf("UpdatedAt = %s, quer %s", client.UpdatedAt, rotatedAt)
	}
}

// Uma rotação nova encerra o período de graça do segredo anterior a ela: nunca
// há mais de dois válidos.
func TestRotateSecretTwiceDropsOldest(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	first := createdAt.Add(time.Hour)
	second := first.Add(time.Hour)
	if err := client.RotateSecret(mustHash(t, "hash-2"), first, 24*time.Hour); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if err := client.RotateSecret(mustHash(t, "hash-3"), second, 24*time.Hour); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}

	if got := validHashes(client, second); !slices.Equal(got, []string{"hash-3", "hash-2"}) {
		t.Errorf("segredos válidos = %v, quer [hash-3 hash-2]", got)
	}
}

func TestRotateSecretWithZeroGraceRevokesPrevious(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	if err := client.RotateSecret(mustHash(t, "hash-2"), createdAt, 0); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if got := validHashes(client, createdAt); !slices.Equal(got, []string{"hash-2"}) {
		t.Errorf("segredos válidos = %v, quer só [hash-2]", got)
	}
}

func TestRotateSecretRejectsPublicClientAndInvalidGrace(t *testing.T) {
	t.Parallel()

	public, err := domain.NewClient(id(t), tenant(t), name(t, "SPA"),
		settings(t, "public", []string{"authorization_code"}, []string{callback}), domain.SecretHash{}, createdAt)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := public.RotateSecret(mustHash(t, "hash-2"), createdAt, time.Hour); !errors.Is(err, domain.ErrPublicClientSecret) {
		t.Errorf("RotateSecret no público = %v, quer ErrPublicClientSecret", err)
	}

	for _, grace := range []time.Duration{-time.Second, domain.MaxSecretGrace + time.Second} {
		client := confidentialClient(t)
		if err := client.RotateSecret(mustHash(t, "hash-2"), createdAt, grace); !errors.Is(err, domain.ErrInvalidSecretGrace) {
			t.Errorf("RotateSecret com graça %s = %v, quer ErrInvalidSecretGrace", grace, err)
		}
		if got := validHashes(client, createdAt); !slices.Equal(got, []string{"hash-1"}) {
			t.Errorf("rotação recusada mudou os segredos: %v", got)
		}
	}
}

func TestClientDoesNotExposeSecretHashWhenFormatted(t *testing.T) {
	t.Parallel()

	if out := fmt.Sprintf("%+v", confidentialClient(t)); strings.Contains(out, "hash-1") {
		t.Errorf("Sprintf(%%+v, client) = %q, expõe o hash", out)
	}
}

func confidentialClient(t *testing.T) domain.Client {
	t.Helper()

	s := settings(t, "confidential", []string{"authorization_code", "client_credentials"}, []string{callback})
	client, err := domain.NewClient(id(t), tenant(t), name(t, "Portal da Acme"), s, mustHash(t, "hash-1"), createdAt)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func validHashes(client domain.Client, now time.Time) []string {
	var out []string
	for _, hash := range client.ValidSecrets(now) {
		out = append(out, hash.Encoded())
	}
	return out
}

func settings(t *testing.T, clientType string, grants, uris []string) domain.Settings {
	t.Helper()

	s, err := newSettings(t, clientType, grants, uris)
	if err != nil {
		t.Fatalf("NewSettings: %v", err)
	}
	return s
}

func redirectURIs(t *testing.T, raw ...string) domain.RedirectURIs {
	t.Helper()

	uris, err := domain.NewRedirectURIs(raw)
	if err != nil {
		t.Fatalf("NewRedirectURIs: %v", err)
	}
	return uris
}

func mustHash(t *testing.T, raw string) domain.SecretHash {
	t.Helper()

	hash, err := domain.ParseSecretHash(raw)
	if err != nil {
		t.Fatalf("ParseSecretHash: %v", err)
	}
	return hash
}

func id(t *testing.T) domain.ClientID {
	t.Helper()

	parsed, err := domain.ParseClientID(clientID)
	if err != nil {
		t.Fatalf("ParseClientID: %v", err)
	}
	return parsed
}

func tenant(t *testing.T) domain.TenantID {
	t.Helper()

	parsed, err := domain.ParseTenantID(tenantID)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	return parsed
}

func name(t *testing.T, raw string) domain.Name {
	t.Helper()

	parsed, err := domain.NewName(raw)
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	return parsed
}
