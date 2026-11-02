package application_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

func newAuthenticateUser(t *testing.T, users *fakeUsers, hasher *fakeHasher) *application.AuthenticateUser {
	t.Helper()

	uc, err := application.NewAuthenticateUser(t.Context(), users, hasher)
	if err != nil {
		t.Fatalf("NewAuthenticateUser: %v", err)
	}
	return uc
}

func TestAuthenticateUserReturnsUserForRightPassword(t *testing.T) {
	t.Parallel()

	uc := newAuthenticateUser(t, newFakeUsers(user(t, tenantA, anaID, "ana@acme.com")), &fakeHasher{})

	out, err := uc.Execute(t.Context(), application.AuthenticateUserInput{TenantID: tenantA, Email: " Ana@Acme.com ", Password: secret})
	if err != nil || out.ID != anaID {
		t.Errorf("Execute = %+v, %v; quer a ana", out, err)
	}
}

// Senha errada, e-mail que não existe e e-mail de outro tenant têm de ser
// indistinguíveis: mesmo erro, mesma mensagem e uma conferência de hash cada.
func TestAuthenticateUserRejectsWrongPasswordAndUnknownEmailAlike(t *testing.T) {
	t.Parallel()

	tests := map[string]application.AuthenticateUserInput{
		"senha errada":   {TenantID: tenantA, Email: "ana@acme.com", Password: secret + " errada"},
		"e-mail ausente": {TenantID: tenantA, Email: "bea@acme.com", Password: secret},
		"outro tenant":   {TenantID: tenantB, Email: "ana@acme.com", Password: secret},
	}
	messages := map[string]bool{}
	for name, in := range tests {
		hasher := &fakeHasher{}
		uc := newAuthenticateUser(t, newFakeUsers(user(t, tenantA, anaID, "ana@acme.com")), hasher)

		_, err := uc.Execute(t.Context(), in)
		if !errors.Is(err, application.ErrInvalidCredentials) {
			t.Errorf("%s: Execute = %v, quer ErrInvalidCredentials", name, err)
			continue
		}
		if len(hasher.verified) != 1 {
			t.Errorf("%s: conferiu %d hashes, quer 1", name, len(hasher.verified))
		}
		messages[strings.ReplaceAll(err.Error(), tenantB, tenantA)] = true
	}
	if len(messages) != 1 {
		t.Errorf("mensagens diferentes revelam o motivo: %v", messages)
	}
}

// Credenciais que nem passam na validação não podem aparecer no erro, que
// acaba em log.
func TestAuthenticateUserRejectsMalformedCredentialsWithoutEchoingThem(t *testing.T) {
	t.Parallel()

	tests := []application.AuthenticateUserInput{
		{TenantID: tenantA, Email: "ana-sem-arroba", Password: secret},
		{TenantID: tenantA, Email: "ana@acme.com", Password: "curta-demais"},
	}
	for _, in := range tests {
		uc := newAuthenticateUser(t, newFakeUsers(user(t, tenantA, anaID, "ana@acme.com")), &fakeHasher{})

		_, err := uc.Execute(t.Context(), in)
		if !errors.Is(err, application.ErrInvalidCredentials) {
			t.Errorf("Execute(%q) = %v, quer ErrInvalidCredentials", in.Email, err)
			continue
		}
		if strings.Contains(err.Error(), in.Email) || strings.Contains(err.Error(), in.Password) {
			t.Errorf("o erro repete as credenciais: %v", err)
		}
	}
}

func TestAuthenticateUserRejectsMalformedTenant(t *testing.T) {
	t.Parallel()

	uc := newAuthenticateUser(t, newFakeUsers(), &fakeHasher{})
	in := application.AuthenticateUserInput{TenantID: "acme", Email: "ana@acme.com", Password: secret}
	if _, err := uc.Execute(t.Context(), in); !errors.Is(err, domain.ErrInvalidTenantID) {
		t.Errorf("Execute = %v, quer ErrInvalidTenantID", err)
	}
}

// Uma falha do verificador é erro do servidor, não credencial errada.
func TestAuthenticateUserReportsVerifierFailure(t *testing.T) {
	t.Parallel()

	for _, email := range []string{"ana@acme.com", "bea@acme.com"} {
		uc := newAuthenticateUser(t, newFakeUsers(user(t, tenantA, anaID, "ana@acme.com")), &fakeHasher{verifyErr: errBoom})

		_, err := uc.Execute(t.Context(), application.AuthenticateUserInput{TenantID: tenantA, Email: email, Password: secret})
		if !errors.Is(err, errBoom) || errors.Is(err, application.ErrInvalidCredentials) {
			t.Errorf("Execute(%s) = %v, quer o erro do verificador", email, err)
		}
	}
}

func TestNewAuthenticateUserFailsWhenDummyHashFails(t *testing.T) {
	t.Parallel()

	if _, err := application.NewAuthenticateUser(t.Context(), newFakeUsers(), &fakeHasher{err: errBoom}); !errors.Is(err, errBoom) {
		t.Errorf("NewAuthenticateUser = %v, quer o erro do hasher", err)
	}
}
