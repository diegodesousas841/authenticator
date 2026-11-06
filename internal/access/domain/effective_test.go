package domain_test

import (
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func TestEffectiveForUser(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                               string
		held, requested, defaults, allowed []string
		want                               []string
	}{
		{"intersecção dos três", []string{"a:r", "a:w"}, []string{"a:r", "a:w"}, nil, []string{"a:r"}, []string{"a:r"}},
		{"o usuário não ganha o que não tem", []string{"a:r"}, []string{"a:w"}, nil, []string{"a:w"}, []string{}},
		{"o client limita o usuário", []string{"a:r", "a:w"}, []string{"a:w"}, nil, []string{"a:r"}, []string{}},
		{"sem pedido vale o padrão", []string{"a:r", "a:w"}, nil, []string{"a:r"}, []string{"a:r", "a:w"}, []string{"a:r"}},
		{"o padrão também passa pelo permitido", []string{"a:r"}, nil, []string{"a:r"}, nil, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := domain.EffectiveForUser(mustPermissions(t, tt.held...), mustPermissions(t, tt.requested...),
				mustPermissions(t, tt.defaults...), mustPermissions(t, tt.allowed...))
			if !reflect.DeepEqual(got.Strings(), tt.want) {
				t.Errorf("EffectiveForUser = %v, quer %v", got.Strings(), tt.want)
			}
		})
	}
}

func TestEffectiveForClient(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                      string
		held, requested, defaults []string
		want                      []string
	}{
		{"intersecção dos dois", []string{"a:r", "a:w"}, []string{"a:r"}, nil, []string{"a:r"}},
		{"o client não ganha o que não tem", []string{"a:r"}, []string{"a:w"}, nil, []string{}},
		{"sem pedido vale o padrão", []string{"a:r", "a:w"}, nil, []string{"a:w"}, []string{"a:w"}},
		{"sem pedido nem padrão não há permissão", []string{"a:r"}, nil, nil, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := domain.EffectiveForClient(mustPermissions(t, tt.held...), mustPermissions(t, tt.requested...), mustPermissions(t, tt.defaults...))
			if !reflect.DeepEqual(got.Strings(), tt.want) {
				t.Errorf("EffectiveForClient = %v, quer %v", got.Strings(), tt.want)
			}
		})
	}
}

func TestHeldPermissionsMergesRolesForTheAPI(t *testing.T) {
	t.Parallel()

	read := rolePermission(t, billing, "invoices:read")
	write := rolePermission(t, billing, "invoices:write")
	other := rolePermission(t, payments, "charges:read")
	api, err := domain.ParseAPIID(billing)
	if err != nil {
		t.Fatalf("ParseAPIID: %v", err)
	}
	got := domain.HeldPermissions([]domain.Role{newRole(t, write, other), newRole(t, read, write)}, api)
	if want := []string{"invoices:read", "invoices:write"}; !reflect.DeepEqual(got.Strings(), want) {
		t.Errorf("HeldPermissions = %v, quer %v", got.Strings(), want)
	}
}
