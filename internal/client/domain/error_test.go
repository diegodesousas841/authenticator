package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{domain.ErrInvalidClientID, "invalid_client_id"},
		{domain.ErrInvalidTenantID, "invalid_tenant_id"},
		{domain.ErrNameRequired, "name_required"},
		{domain.ErrNameTooLong, "name_too_long"},
		{domain.ErrInvalidName, "invalid_name"},
		{domain.ErrInvalidClientType, "invalid_client_type"},
		{domain.ErrGrantTypesRequired, "grant_types_required"},
		{domain.ErrUnknownGrantType, "unknown_grant_type"},
		{domain.ErrDuplicateGrantType, "duplicate_grant_type"},
		{domain.ErrInvalidRedirectURI, "invalid_redirect_uri"},
		{domain.ErrTooManyRedirectURIs, "too_many_redirect_uris"},
		{domain.ErrDuplicateRedirectURI, "duplicate_redirect_uri"},
		{domain.ErrPublicClientCredentialsNotAllowed, "public_client_credentials_not_allowed"},
		{domain.ErrRedirectURIRequired, "redirect_uri_required"},
		{domain.ErrRedirectURINotAllowed, "redirect_uri_not_allowed"},
		{domain.ErrRefreshTokenRequiresAuthorizationCode, "refresh_token_requires_authorization_code"},
		{domain.ErrInvalidSecretGrace, "invalid_secret_grace"},
		{domain.ErrPublicClientSecret, "public_client"},
		{domain.ErrInvalidScope, "invalid_scope"},
		{domain.ErrDuplicateScope, "duplicate_scope"},
		{domain.ErrTooManyScopes, "too_many_scopes"},
		{domain.ErrDefaultScopeNotAllowed, "default_scope_not_allowed"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
