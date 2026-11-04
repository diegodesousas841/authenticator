package application

import (
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// ClientOutput é um client como os casos de uso o devolvem. Os hashes dos
// segredos nunca saem da aplicação.
type ClientOutput struct {
	ID           string
	TenantID     string
	Name         string
	Type         string
	GrantTypes   []string
	RedirectURIs []string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func toClientOutput(client domain.Client) ClientOutput {
	return ClientOutput{
		ID:           client.ID.String(),
		TenantID:     client.TenantID.String(),
		Name:         client.Name.String(),
		Type:         string(client.Settings.Type),
		GrantTypes:   client.Settings.Grants.Strings(),
		RedirectURIs: client.Settings.RedirectURIs.Strings(),
		CreatedAt:    client.CreatedAt,
		UpdatedAt:    client.UpdatedAt,
	}
}
