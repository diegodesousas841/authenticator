package application

import (
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// TenantOutput é um tenant como os casos de uso o devolvem.
type TenantOutput struct {
	ID        string
	Slug      string
	Name      string
	Status    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func toTenantOutput(tenant domain.Tenant) TenantOutput {
	return TenantOutput{
		ID:        tenant.ID.String(),
		Slug:      tenant.Slug.String(),
		Name:      tenant.Name.String(),
		Status:    string(tenant.Status),
		CreatedAt: tenant.CreatedAt,
		UpdatedAt: tenant.UpdatedAt,
	}
}
