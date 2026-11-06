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
	// AllowedScopes e DefaultScopes voltam nil num client sem scopes.
	AllowedScopes []ScopeOutput
	DefaultScopes []ScopeOutput
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ScopeInput é um scope como o pedido o traz: uma permissão de uma API.
type ScopeInput struct {
	APIID      string
	Permission string
}

// ScopeOutput é um scope como os casos de uso o devolvem.
type ScopeOutput struct {
	APIID      string
	Permission string
}

func toClientOutput(client domain.Client) ClientOutput {
	return ClientOutput{
		ID:            client.ID.String(),
		TenantID:      client.TenantID.String(),
		Name:          client.Name.String(),
		Type:          string(client.Settings.Type),
		GrantTypes:    client.Settings.Grants.Strings(),
		RedirectURIs:  client.Settings.RedirectURIs.Strings(),
		AllowedScopes: toScopeOutputs(client.Scopes.Allowed),
		DefaultScopes: toScopeOutputs(client.Scopes.Default),
		CreatedAt:     client.CreatedAt,
		UpdatedAt:     client.UpdatedAt,
	}
}

func toScopeOutputs(scopes domain.Scopes) []ScopeOutput {
	var out []ScopeOutput
	for _, scope := range scopes {
		out = append(out, ScopeOutput{APIID: scope.APIID(), Permission: scope.Permission()})
	}
	return out
}

func parseScopeList(in []ScopeInput) (domain.Scopes, error) {
	list := make([]domain.Scope, 0, len(in))
	for _, item := range in {
		scope, err := domain.NewScope(item.APIID, item.Permission)
		if err != nil {
			return nil, err
		}
		list = append(list, scope)
	}
	return domain.NewScopes(list)
}

// parseClientScopes valida os scopes permitidos e o conjunto padrão.
func parseClientScopes(allowed, defaults []ScopeInput) (domain.ClientScopes, error) {
	parsedAllowed, err := parseScopeList(allowed)
	if err != nil {
		return domain.ClientScopes{}, err
	}
	parsedDefaults, err := parseScopeList(defaults)
	if err != nil {
		return domain.ClientScopes{}, err
	}
	return domain.NewClientScopes(parsedAllowed, parsedDefaults)
}
