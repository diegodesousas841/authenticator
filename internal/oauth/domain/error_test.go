package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{domain.ErrInvalidTenantID, "invalid_tenant_id"},
		{domain.ErrInvalidKeyID, "invalid_key_id"},
		{domain.ErrKeyRotationPending, "key_rotation_pending"},
		{domain.ErrInvalidRequest, "invalid_request"},
		{domain.ErrUnsupportedGrantType, "unsupported_grant_type"},
		{domain.ErrUnauthorizedClient, "unauthorized_client"},
		{domain.ErrInvalidScope, "invalid_scope"},
		{domain.ErrInvalidTarget, "invalid_target"},
		{domain.ErrInvalidTokenID, "invalid_token_id"},
		{domain.ErrUnsupportedResponseType, "unsupported_response_type"},
		{domain.ErrInvalidRedirectURI, "invalid_redirect_uri"},
		{domain.ErrInvalidGrant, "invalid_grant"},
		{domain.ErrAccessDenied, "access_denied"},
		{domain.ErrInvalidRequestID, "invalid_request_id"},
		{domain.ErrAuthorizationRequestNotFound, "authorization_request_not_found"},
		{domain.ErrAuthorizationRequestExpired, "authorization_request_expired"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
