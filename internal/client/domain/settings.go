package domain

// Erros de um tipo, grants e redirect URIs que não combinam.
const (
	// ErrPublicClientCredentialsNotAllowed indica um client público com
	// client_credentials, que exige segredo.
	ErrPublicClientCredentialsNotAllowed Error = "public_client_credentials_not_allowed"
	// ErrRedirectURIRequired indica authorization_code sem redirect URI.
	ErrRedirectURIRequired Error = "redirect_uri_required"
	// ErrRedirectURINotAllowed indica redirect URIs sem authorization_code, o
	// único grant que as usa.
	ErrRedirectURINotAllowed Error = "redirect_uri_not_allowed"
	// ErrRefreshTokenRequiresAuthorizationCode indica refresh_token sem
	// authorization_code, o único grant que o emite.
	ErrRefreshTokenRequiresAuthorizationCode Error = "refresh_token_requires_authorization_code"
)

// Settings são o tipo, os grants e as redirect URIs de um client, validados
// juntos: cada regra depende de mais de um deles.
type Settings struct {
	Type         ClientType
	Grants       GrantTypes
	RedirectURIs RedirectURIs
}

// NewSettings valida as combinações e devolve as Settings, ou o erro da regra
// que elas quebram.
func NewSettings(clientType ClientType, grants GrantTypes, uris RedirectURIs) (Settings, error) {
	code := grants.Has(GrantAuthorizationCode)
	switch {
	case clientType == ClientTypePublic && grants.Has(GrantClientCredentials):
		return Settings{}, ErrPublicClientCredentialsNotAllowed
	case code && len(uris) == 0:
		return Settings{}, ErrRedirectURIRequired
	case !code && len(uris) > 0:
		return Settings{}, ErrRedirectURINotAllowed
	case grants.Has(GrantRefreshToken) && !code:
		return Settings{}, ErrRefreshTokenRequiresAuthorizationCode
	}
	return Settings{Type: clientType, Grants: grants, RedirectURIs: uris}, nil
}
