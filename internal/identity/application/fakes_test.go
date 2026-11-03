package application_test

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// fixedTime é o instante que o relógio falso devolve.
var fixedTime = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	tenantB       = "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	anaID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	beaID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
	caioID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a03"

	secret = "correct horse battery staple"
)

var errBoom = errors.New("falha simulada")

type fakeClock struct{ now time.Time }

func (c fakeClock) Now() time.Time { return c.now }

// fakeIDs devolve os IDs na ordem dada, ou err.
type fakeIDs struct {
	ids []string
	err error
}

func (f *fakeIDs) NewID() (domain.UserID, error) {
	if f.err != nil {
		return domain.UserID{}, f.err
	}
	raw := f.ids[0]
	f.ids = f.ids[1:]
	return domain.ParseUserID(raw)
}

// fakeHasher devolve um hash legível, que deixa o teste conferir qual senha
// virou hash, e confere a senha comparando com esse hash.
type fakeHasher struct {
	calls     int
	err       error
	verified  []string
	verifyErr error
}

func (f *fakeHasher) Verify(_ context.Context, hash domain.PasswordHash, password domain.Password) (bool, error) {
	f.verified = append(f.verified, hash.Encoded())
	if f.verifyErr != nil {
		return false, f.verifyErr
	}
	return hash.Encoded() == fakeHash(password.Plaintext()), nil
}

func (f *fakeHasher) Hash(_ context.Context, password domain.Password) (domain.PasswordHash, error) {
	f.calls++
	if f.err != nil {
		return domain.PasswordHash{}, f.err
	}
	return domain.ParsePasswordHash(fakeHash(password.Plaintext()))
}

func fakeHash(plaintext string) string {
	return "hashed:" + plaintext
}

// fakeUsers substitui o banco nos testes e cumpre o contrato das portas de
// usuário: e-mail único por tenant, ErrTenantNotFound para tenant que não
// existe e nada visível entre tenants.
type fakeUsers struct {
	tenants   map[string]bool
	users     []domain.User
	writes    int
	lastLimit int
}

// newFakeUsers conhece os tenants A e B e começa com users.
func newFakeUsers(users ...domain.User) *fakeUsers {
	return &fakeUsers{tenants: map[string]bool{tenantA: true, tenantB: true}, users: users}
}

func (f *fakeUsers) Create(_ context.Context, user domain.User) error {
	f.writes++
	if !f.tenants[user.TenantID.String()] {
		return application.ErrTenantNotFound
	}
	for _, existing := range f.users {
		if existing.TenantID == user.TenantID && existing.Email == user.Email {
			return application.ErrEmailTaken
		}
	}
	f.users = append(f.users, user)
	return nil
}

func (f *fakeUsers) FindByID(_ context.Context, tenantID domain.TenantID, id domain.UserID) (domain.User, error) {
	for _, user := range f.users {
		if user.TenantID == tenantID && user.ID == id {
			return user, nil
		}
	}
	return domain.User{}, application.ErrUserNotFound
}

func (f *fakeUsers) FindByEmail(_ context.Context, tenantID domain.TenantID, email domain.Email) (domain.User, error) {
	for _, user := range f.users {
		if user.TenantID == tenantID && user.Email == email {
			return user, nil
		}
	}
	return domain.User{}, application.ErrUserNotFound
}

func (f *fakeUsers) List(_ context.Context, tenantID domain.TenantID, after domain.UserID, limit int) ([]domain.User, error) {
	f.lastLimit = limit
	var page []domain.User
	for _, user := range f.users {
		if user.TenantID == tenantID && user.ID.String() > after.String() {
			page = append(page, user)
		}
	}
	slices.SortFunc(page, func(a, b domain.User) int { return cmp.Compare(a.ID.String(), b.ID.String()) })
	return page[:min(limit, len(page))], nil
}

// user monta um usuário do tenant com o hash falso de secret.
func user(t *testing.T, tenant, id, email string) domain.User {
	t.Helper()

	parsedTenant, err := domain.ParseTenantID(tenant)
	if err != nil {
		t.Fatalf("ParseTenantID(%q): %v", tenant, err)
	}
	parsedID, err := domain.ParseUserID(id)
	if err != nil {
		t.Fatalf("ParseUserID(%q): %v", id, err)
	}
	parsedEmail, err := domain.NewEmail(email)
	if err != nil {
		t.Fatalf("NewEmail(%q): %v", email, err)
	}
	name, err := domain.NewName("Usuário " + email)
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	hash, err := domain.ParsePasswordHash(fakeHash(secret))
	if err != nil {
		t.Fatalf("ParsePasswordHash: %v", err)
	}
	return domain.NewUser(parsedID, parsedTenant, parsedEmail, name, hash, fixedTime)
}
