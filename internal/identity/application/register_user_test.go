package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

func validRegistration() application.RegisterUserInput {
	return application.RegisterUserInput{TenantID: tenantA, Email: " Ana@Acme.com ", Name: " Ana ", Password: secret}
}

func TestRegisterUserSavesUserWithHashedPassword(t *testing.T) {
	t.Parallel()

	users := newFakeUsers()
	uc := application.NewRegisterUser(users, &fakeHasher{}, &fakeIDs{ids: []string{anaID}}, fakeClock{fixedTime})

	out, err := uc.Execute(t.Context(), validRegistration())
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := application.UserOutput{
		ID: anaID, TenantID: tenantA, Email: "ana@acme.com", Name: "Ana", CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	if out != want {
		t.Errorf("Execute = %+v, quer %+v", out, want)
	}
	if len(users.users) != 1 || users.users[0].PasswordHash.Encoded() != fakeHash(secret) {
		t.Errorf("gravou %+v, quer um usuário com o hash da senha", users.users)
	}
}

// A entrada é toda validada antes do hash, que é caro.
func TestRegisterUserRejectsInvalidInputBeforeHashing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		change func(*application.RegisterUserInput)
		want   error
	}{
		{func(in *application.RegisterUserInput) { in.TenantID = "acme" }, application.ErrTenantNotFound},
		{func(in *application.RegisterUserInput) { in.Email = "ana" }, domain.ErrInvalidEmail},
		{func(in *application.RegisterUserInput) { in.Name = " " }, domain.ErrNameRequired},
		{func(in *application.RegisterUserInput) { in.Password = "curta" }, domain.ErrPasswordTooShort},
	}
	for _, tt := range tests {
		in := validRegistration()
		tt.change(&in)
		users, hasher := newFakeUsers(), &fakeHasher{}
		uc := application.NewRegisterUser(users, hasher, &fakeIDs{ids: []string{anaID}}, fakeClock{fixedTime})

		if _, err := uc.Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("Execute = %v, quer %v", err, tt.want)
		}
		if hasher.calls != 0 || users.writes != 0 {
			t.Errorf("Execute com %v calculou %d hashes e gravou %d vezes, quer nenhum", tt.want, hasher.calls, users.writes)
		}
	}
}

// O e-mail é único dentro do tenant, não entre tenants.
func TestRegisterUserRejectsEmailTakenInSameTenant(t *testing.T) {
	t.Parallel()

	users := newFakeUsers(user(t, tenantA, beaID, "ana@acme.com"))
	uc := application.NewRegisterUser(users, &fakeHasher{}, &fakeIDs{ids: []string{anaID, caioID}}, fakeClock{fixedTime})

	if _, err := uc.Execute(t.Context(), validRegistration()); !errors.Is(err, application.ErrEmailTaken) {
		t.Errorf("Execute no mesmo tenant = %v, quer ErrEmailTaken", err)
	}
	other := validRegistration()
	other.TenantID = tenantB
	if _, err := uc.Execute(t.Context(), other); err != nil {
		t.Errorf("Execute em outro tenant = %v, quer sucesso", err)
	}
}

func TestRegisterUserRejectsUnknownTenant(t *testing.T) {
	t.Parallel()

	in := validRegistration()
	in.TenantID = unknownTenant
	uc := application.NewRegisterUser(newFakeUsers(), &fakeHasher{}, &fakeIDs{ids: []string{anaID}}, fakeClock{fixedTime})

	if _, err := uc.Execute(t.Context(), in); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Execute = %v, quer ErrTenantNotFound", err)
	}
}

func TestRegisterUserFailsWhenDependencyFails(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		hasher *fakeHasher
		ids    *fakeIDs
	}{
		"hash": {&fakeHasher{err: errBoom}, &fakeIDs{ids: []string{anaID}}},
		"ID":   {&fakeHasher{}, &fakeIDs{err: errBoom}},
	}
	for name, tt := range tests {
		users := newFakeUsers()
		uc := application.NewRegisterUser(users, tt.hasher, tt.ids, fakeClock{fixedTime})

		if _, err := uc.Execute(t.Context(), validRegistration()); !errors.Is(err, errBoom) {
			t.Errorf("falha no %s: Execute = %v, quer o erro da dependência", name, err)
		}
		if users.writes != 0 {
			t.Errorf("falha no %s: gravou mesmo assim", name)
		}
	}
}
