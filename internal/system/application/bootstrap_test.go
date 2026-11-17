package application_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/system/application"
)

var errBoom = errors.New("falha simulada")

// rootPassword é a senha falsa do primeiro administrador dos testes.
const rootPassword = "senha-muito-longa" //nolint:gosec // G101: senha falsa, só do teste

// fakeContexts implementa todas as portas, registra cada chamada e falha na
// etapa failAt.
type fakeContexts struct {
	calls  []string
	failAt string
	err    error
}

func (f *fakeContexts) call(step, detail string) error {
	f.calls = append(f.calls, step+" "+detail)
	if step == f.failAt {
		return f.err
	}
	return nil
}

func (f *fakeContexts) Create(_ context.Context, slug, name string) (string, error) {
	return "tenant-1", f.call("tenant", slug+"/"+name)
}

func (f *fakeContexts) Register(_ context.Context, tenantID, email, name, _ string) (string, error) {
	return "user-1", f.call("user", tenantID+"/"+email+"/"+name)
}

func (f *fakeContexts) CreateFirst(_ context.Context, tenantID string) error {
	return f.call("key", tenantID)
}

type fakeAPIs struct{ *fakeContexts }

func (f fakeAPIs) Create(_ context.Context, tenantID, audience, name string, permissions []string) (string, error) {
	return "api-1", f.call("api", fmt.Sprintf("%s/%s/%s/%v", tenantID, audience, name, permissions))
}

type fakeRoles struct{ *fakeContexts }

func (f fakeRoles) Create(_ context.Context, tenantID, name string, permissions []application.Permission) (string, error) {
	return "role-1", f.call("role", fmt.Sprintf("%s/%s/%v", tenantID, name, permissions))
}

func (f *fakeContexts) CreateMachine(_ context.Context, tenantID, name string, scopes []application.Permission) (application.ClientCredentials, error) {
	return application.ClientCredentials{ID: "client-1", Secret: "segredo"}, f.call("client", fmt.Sprintf("%s/%s/%v", tenantID, name, scopes))
}

func (f *fakeContexts) Assign(_ context.Context, tenantID, roleID string, subject application.Subject) error {
	return f.call("assign", tenantID+"/"+roleID+"/"+subject.Type+"/"+subject.ID)
}

func bootstrap(f *fakeContexts) *application.BootstrapSystem {
	return application.NewBootstrapSystem(application.BootstrapDeps{
		Tenants: f, Users: f, Keys: f, APIs: fakeAPIs{f}, Roles: fakeRoles{f}, Clients: f, Assignments: f,
	})
}

func input() application.BootstrapInput {
	return application.BootstrapInput{
		Slug: "system", Audience: "https://authenticator/admin", Permission: "admin:manage",
		Email: "root@acme.com", Name: "Root", Password: rootPassword,
	}
}

func TestBootstrapCreatesTheSystemTenantAndTheFirstAdmin(t *testing.T) {
	t.Parallel()

	f := &fakeContexts{}
	out, err := bootstrap(f).Execute(t.Context(), input())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if out != (application.BootstrapOutput{TenantID: "tenant-1", UserID: "user-1", ClientID: "client-1", ClientSecret: "segredo"}) {
		t.Errorf("Execute = %+v", out)
	}
	want := []string{
		"tenant system/Sistema",
		"user tenant-1/root@acme.com/Root",
		"key tenant-1",
		"api tenant-1/https://authenticator/admin/Administração/[admin:manage]",
		"role tenant-1/Administradores/[{api-1 admin:manage}]",
		"client tenant-1/Automação/[{api-1 admin:manage}]",
		"assign tenant-1/role-1/user/user-1",
		"assign tenant-1/role-1/client/client-1",
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("chamadas = %q\nquer %q", f.calls, want)
	}
}

func TestBootstrapStopsAtTheFirstFailure(t *testing.T) {
	t.Parallel()

	for i, step := range []string{"tenant", "user", "key", "api", "role", "client", "assign"} {
		f := &fakeContexts{failAt: step, err: errBoom}
		if _, err := bootstrap(f).Execute(t.Context(), input()); !errors.Is(err, errBoom) {
			t.Errorf("falha em %s: Execute = %v, quer errBoom", step, err)
		}
		if len(f.calls) != i+1 {
			t.Errorf("falha em %s: seguiu até %q", step, f.calls)
		}
	}
}

func TestBootstrapRefusesAnExistingSlug(t *testing.T) {
	t.Parallel()

	f := &fakeContexts{failAt: "tenant", err: application.ErrAlreadyBootstrapped}
	if _, err := bootstrap(f).Execute(t.Context(), input()); !errors.Is(err, application.ErrAlreadyBootstrapped) {
		t.Errorf("Execute = %v, quer ErrAlreadyBootstrapped", err)
	}
}

func TestBootstrapInputNeverShowsThePassword(t *testing.T) {
	t.Parallel()

	in := input()
	for _, formatted := range []string{fmt.Sprint(in), fmt.Sprintf("%+v", in), fmt.Sprintf("%#v", in)} {
		if strings.Contains(formatted, in.Password) {
			t.Errorf("a senha apareceu em %q", formatted)
		}
	}
}
