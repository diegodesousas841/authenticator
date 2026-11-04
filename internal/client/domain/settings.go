package domain

import (
	"errors"
	"fmt"
)

// ErrInvalidSettings indica um tipo, grants e redirect URIs que não combinam.
var ErrInvalidSettings = errors.New("configuração de client inválida")

// Settings são o tipo, os grants e as redirect URIs de um client, validados
// juntos: cada regra depende de mais de um deles.
type Settings struct {
	Type         ClientType
	Grants       GrantTypes
	RedirectURIs RedirectURIs
}

// NewSettings valida as combinações e devolve as Settings. Devolve
// ErrInvalidSettings, com o motivo, quando:
//   - um client público pede client_credentials, que exige segredo;
//   - authorization_code vem sem redirect URI, ou URIs vêm sem ele;
//   - refresh_token vem sem authorization_code, o único grant que o emite.
func NewSettings(clientType ClientType, grants GrantTypes, uris RedirectURIs) (Settings, error) {
	code := grants.Has(GrantAuthorizationCode)
	var reason string
	switch {
	case clientType == ClientTypePublic && grants.Has(GrantClientCredentials):
		reason = "client público não pode usar client_credentials, porque não tem segredo"
	case code && len(uris) == 0:
		reason = "authorization_code exige ao menos uma redirect URI"
	case !code && len(uris) > 0:
		reason = "redirect URIs só servem ao authorization_code"
	case grants.Has(GrantRefreshToken) && !code:
		reason = "refresh_token exige authorization_code"
	default:
		return Settings{Type: clientType, Grants: grants, RedirectURIs: uris}, nil
	}
	return Settings{}, fmt.Errorf("%w: %s", ErrInvalidSettings, reason)
}
