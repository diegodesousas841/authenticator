package application_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

var later = fixedTime.Add(time.Hour)

func TestRenameTenantSavesNewName(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants(tenant(t, acmeID, "acme", "Acme"))
	uc := application.NewRenameTenant(tenants, fakeClock{later})

	out, err := uc.Execute(t.Context(), application.RenameTenantInput{ID: acmeID, Name: "Acme Brasil"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Name != "Acme Brasil" || !out.UpdatedAt.Equal(later) {
		t.Errorf("Execute = %+v, quer Acme Brasil atualizado em %s", out, later)
	}
	if saved := tenants.byID[acmeID]; saved.Name.String() != "Acme Brasil" {
		t.Errorf("nome gravado = %q, quer Acme Brasil", saved.Name)
	}
}

func TestRenameTenantRejectsInvalidName(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants(tenant(t, acmeID, "acme", "Acme"))
	_, err := application.NewRenameTenant(tenants, fakeClock{later}).Execute(t.Context(), application.RenameTenantInput{ID: acmeID, Name: ""})
	if !errors.Is(err, domain.ErrInvalidName) || tenants.writes != 0 {
		t.Errorf("Execute = %v com %d gravações, quer ErrInvalidName sem gravar", err, tenants.writes)
	}
}

func TestDisableAndEnableTenantSaveStatus(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants(tenant(t, acmeID, "acme", "Acme"))
	out, err := application.NewDisableTenant(tenants, fakeClock{later}).Execute(t.Context(), application.ChangeTenantStatusInput{ID: acmeID})
	if err != nil || out.Status != "disabled" || tenants.byID[acmeID].Status != domain.StatusDisabled {
		t.Fatalf("Disable = %+v, %v; quer desativado e gravado", out, err)
	}

	out, err = application.NewEnableTenant(tenants, fakeClock{later}).Execute(t.Context(), application.ChangeTenantStatusInput{ID: acmeID})
	if err != nil || out.Status != "active" || tenants.byID[acmeID].Status != domain.StatusActive {
		t.Errorf("Enable = %+v, %v; quer ativo e gravado", out, err)
	}
}

// Repetir Disable não é mudança: o caso de uso não grava de novo.
func TestDisableTenantAlreadyDisabledDoesNotWrite(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants(disabled(tenant(t, acmeID, "acme", "Acme")))
	out, err := application.NewDisableTenant(tenants, fakeClock{later}).Execute(t.Context(), application.ChangeTenantStatusInput{ID: acmeID})
	if err != nil || out.Status != "disabled" || !out.UpdatedAt.Equal(fixedTime) {
		t.Errorf("Execute = %+v, %v; quer desativado sem mudar UpdatedAt", out, err)
	}
	if tenants.writes != 0 {
		t.Errorf("gravou %d vezes, quer 0", tenants.writes)
	}
}

func TestChangeTenantFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id   string
		want error
	}{
		{otherID, application.ErrTenantNotFound},
		{"acme", domain.ErrInvalidID},
	}
	tenants := newFakeTenants(tenant(t, acmeID, "acme", "Acme"))
	for _, tt := range tests {
		_, err := application.NewDisableTenant(tenants, fakeClock{later}).Execute(t.Context(), application.ChangeTenantStatusInput{ID: tt.id})
		if !errors.Is(err, tt.want) {
			t.Errorf("Disable(%q) = %v, quer %v", tt.id, err, tt.want)
		}
		_, err = application.NewRenameTenant(tenants, fakeClock{later}).Execute(t.Context(), application.RenameTenantInput{ID: tt.id, Name: "Nome"})
		if !errors.Is(err, tt.want) {
			t.Errorf("Rename(%q) = %v, quer %v", tt.id, err, tt.want)
		}
	}
}
