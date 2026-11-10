package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{domain.ErrInvalidTenantID, "invalid_tenant_id"},
		{domain.ErrInvalidAPIID, "invalid_api_id"},
		{domain.ErrNameRequired, "name_required"},
		{domain.ErrNameTooLong, "name_too_long"},
		{domain.ErrInvalidName, "invalid_name"},
		{domain.ErrInvalidAudience, "invalid_audience"},
		{domain.ErrAudienceTooLong, "audience_too_long"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
