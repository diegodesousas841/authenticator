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
		{domain.ErrInvalidName, "invalid_name"},
		{domain.ErrInvalidClientType, "invalid_client_type"},
		{domain.ErrInvalidGrantTypes, "invalid_grant_types"},
		{domain.ErrInvalidRedirectURI, "invalid_redirect_uri"},
		{domain.ErrInvalidSettings, "invalid_client_settings"},
		{domain.ErrInvalidSecretGrace, "invalid_secret_grace"},
		{domain.ErrPublicClientSecret, "public_client"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
