package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

func TestNewSlugAcceptsDNSLabel(t *testing.T) {
	t.Parallel()

	valid := []string{
		"acme", "abc", "acme-corp", "acme2", "a1-b2-c3",
		strings.Repeat("a", domain.MaxSlugLength),
	}
	for _, raw := range valid {
		slug, err := domain.NewSlug(raw)
		if err != nil {
			t.Errorf("NewSlug(%q): %v", raw, err)
			continue
		}
		if slug.String() != raw {
			t.Errorf("NewSlug(%q).String() = %q, quer %q", raw, slug.String(), raw)
		}
	}
}

func TestNewSlugRejectsInvalidSlug(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrSlugTooShort},
		{"ab", domain.ErrSlugTooShort},
		{strings.Repeat("a", domain.MaxSlugLength+1), domain.ErrSlugTooLong},
		{"Acme", domain.ErrInvalidSlug},
		{"1acme", domain.ErrInvalidSlug},
		{"-acme", domain.ErrInvalidSlug},
		{"acme-", domain.ErrInvalidSlug},
		{"ac--me", domain.ErrInvalidSlug},
		{"acme_corp", domain.ErrInvalidSlug},
		{"acme corp", domain.ErrInvalidSlug},
		{"açme", domain.ErrInvalidSlug},
	}
	for _, tt := range tests {
		if _, err := domain.NewSlug(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("NewSlug(%.20q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}
