package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func TestNewAudienceAcceptsHTTPSURL(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"https://billing.acme.com", "https://api.acme.com/billing"} {
		if audience, err := domain.NewAudience(raw); err != nil || audience.String() != raw {
			t.Errorf("NewAudience(%q) = %q, %v", raw, audience, err)
		}
	}
}

func TestNewAudienceRejectsInvalidAudience(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrInvalidAudience},
		{"billing", domain.ErrInvalidAudience},
		{"http://billing.acme.com", domain.ErrInvalidAudience},
		{"https://", domain.ErrInvalidAudience},
		{"https://ana@billing.acme.com", domain.ErrInvalidAudience},
		{"https://billing.acme.com?x=1", domain.ErrInvalidAudience},
		{"https://billing.acme.com#x", domain.ErrInvalidAudience},
		{"https://acme.com/" + strings.Repeat("a", domain.MaxAudienceLength), domain.ErrAudienceTooLong},
	}
	for _, tt := range tests {
		if _, err := domain.NewAudience(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewAudience(%.40q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}
