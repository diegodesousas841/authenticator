package domain_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func TestNewPermissionAcceptsResourceAction(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"invoices:read", "credit_notes:write", "a-b:c-d", "v2:read"} {
		if permission, err := domain.NewPermission(raw); err != nil || permission.String() != raw {
			t.Errorf("NewPermission(%q) = %q, %v", raw, permission, err)
		}
	}
}

func TestNewPermissionRejectsInvalidPermission(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrInvalidPermission},
		{"invoices", domain.ErrInvalidPermission},
		{"Invoices:read", domain.ErrInvalidPermission},
		{"1invoices:read", domain.ErrInvalidPermission},
		{"invoices:read:all", domain.ErrInvalidPermission},
		{"invoices:", domain.ErrInvalidPermission},
		{"a:" + strings.Repeat("b", domain.MaxPermissionLength), domain.ErrPermissionTooLong},
	}
	for _, tt := range tests {
		if _, err := domain.NewPermission(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewPermission(%.20q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}

func TestNewPermissionsSortsTheList(t *testing.T) {
	t.Parallel()

	got, err := domain.NewPermissions([]string{"invoices:write", "invoices:read"})
	if err != nil {
		t.Fatalf("NewPermissions: %v", err)
	}
	if want := []string{"invoices:read", "invoices:write"}; !reflect.DeepEqual(got.Strings(), want) {
		t.Errorf("Strings = %v, quer %v", got.Strings(), want)
	}
	if empty, err := domain.NewPermissions(nil); err != nil || len(empty) != 0 {
		t.Errorf("NewPermissions(nil) = %v, %v; quer lista vazia", empty, err)
	}
}

func TestNewPermissionsRejectsInvalidList(t *testing.T) {
	t.Parallel()

	many := make([]string, domain.MaxAPIPermissions+1)
	for i := range many {
		many[i] = fmt.Sprintf("resource:action%s", strings.Repeat("a", i%50)+strings.Repeat("b", i/50))
	}
	tests := []struct {
		raw  []string
		want error
	}{
		{[]string{"invoices"}, domain.ErrInvalidPermission},
		{[]string{"invoices:read", "invoices:read"}, domain.ErrDuplicatePermission},
		{many, domain.ErrTooManyPermissions},
	}
	for _, tt := range tests {
		if _, err := domain.NewPermissions(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewPermissions com %d itens = %v, quer %v", len(tt.raw), err, tt.want)
		}
	}
}
