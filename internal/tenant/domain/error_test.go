package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

func TestErrorsExposeTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  error
		code string
	}{
		{domain.ErrSlugTooShort, "slug_too_short"},
		{domain.ErrSlugTooLong, "slug_too_long"},
		{domain.ErrInvalidSlug, "invalid_slug"},
		{domain.ErrNameRequired, "name_required"},
		{domain.ErrNameTooLong, "name_too_long"},
		{domain.ErrInvalidName, "invalid_name"},
		{domain.ErrInvalidID, "invalid_tenant_id"},
	}
	for _, tt := range tests {
		var coded interface{ Code() string }
		if !errors.As(fmt.Errorf("contexto: %w", tt.err), &coded) || coded.Code() != tt.code {
			t.Errorf("erro %v não expõe o código %s", tt.err, tt.code)
		}
	}
}
