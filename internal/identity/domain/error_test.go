package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{domain.ErrInvalidUserID, "invalid_user_id"},
		{domain.ErrInvalidTenantID, "invalid_tenant_id"},
		{domain.ErrEmailTooLong, "email_too_long"},
		{domain.ErrInvalidEmail, "invalid_email"},
		{domain.ErrNameRequired, "name_required"},
		{domain.ErrNameTooLong, "name_too_long"},
		{domain.ErrInvalidName, "invalid_name"},
		{domain.ErrPasswordTooShort, "password_too_short"},
		{domain.ErrPasswordTooLong, "password_too_long"},
		{domain.ErrPasswordInvalidCharacters, "password_invalid_characters"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
