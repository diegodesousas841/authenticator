package application_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{application.ErrTenantNotFound, "tenant_not_found"},
		{application.ErrAPINotFound, "api_not_found"},
		{application.ErrAudienceTaken, "audience_taken"},
		{application.ErrAPIConflict, "api_conflict"},
		{application.ErrInvalidPagination, "invalid_pagination"},
		{application.ErrRoleNotFound, "role_not_found"},
		{application.ErrRoleNameTaken, "role_name_taken"},
		{application.ErrRoleConflict, "role_conflict"},
		{application.ErrUnknownPermission, "unknown_permission"},
		{application.ErrSubjectNotFound, "subject_not_found"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
