package application

import (
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// APIOutput é uma API como os casos de uso a devolvem.
type APIOutput struct {
	ID          string
	TenantID    string
	Audience    string
	Name        string
	Permissions []string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func toAPIOutput(api domain.API) APIOutput {
	return APIOutput{
		ID: api.ID.String(), TenantID: api.TenantID.String(), Audience: api.Audience.String(), Name: api.Name.String(),
		Permissions: api.Permissions.Strings(), CreatedAt: api.CreatedAt, UpdatedAt: api.UpdatedAt,
	}
}
