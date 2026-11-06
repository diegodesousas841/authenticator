package application_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{application.ErrUserNotFound, "user_not_found"},
		{application.ErrEmailTaken, "email_taken"},
		{application.ErrTenantNotFound, "tenant_not_found"},
		{application.ErrInvalidCredentials, "invalid_credentials"},
		{application.ErrInvalidPagination, "invalid_pagination"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
