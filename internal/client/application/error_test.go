package application_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/application"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{application.ErrClientNotFound, "client_not_found"},
		{application.ErrTenantNotFound, "tenant_not_found"},
		{application.ErrClientConflict, "client_conflict"},
		{application.ErrInvalidClient, "invalid_client"},
		{application.ErrUnknownScope, "unknown_scope"},
		{application.ErrInvalidPagination, "invalid_pagination"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
