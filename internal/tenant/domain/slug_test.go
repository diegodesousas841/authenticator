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

	invalid := []string{
		"", "ab", "Acme", "1acme", "-acme", "acme-", "ac--me", "acme_corp", "acme corp", "açme",
		strings.Repeat("a", domain.MaxSlugLength+1),
	}
	for _, raw := range invalid {
		if _, err := domain.NewSlug(raw); !errors.Is(err, domain.ErrInvalidSlug) {
			t.Errorf("NewSlug(%q) = %v, quer ErrInvalidSlug", raw, err)
		}
	}
}
