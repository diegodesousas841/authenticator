package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

func TestNewEmailNormalizes(t *testing.T) {
	t.Parallel()

	tests := []struct{ raw, want string }{
		{"ana@acme.com", "ana@acme.com"},
		{"  Ana.Silva@Acme.COM  ", "ana.silva@acme.com"},
		{"ana+teste@sub.acme.com.br", "ana+teste@sub.acme.com.br"},
		{strings.Repeat("a", domain.MaxEmailLocalLength) + "@acme.com", strings.Repeat("a", domain.MaxEmailLocalLength) + "@acme.com"},
	}
	for _, tt := range tests {
		email, err := domain.NewEmail(tt.raw)
		if err != nil {
			t.Errorf("NewEmail(%q): %v", tt.raw, err)
			continue
		}
		if email.String() != tt.want {
			t.Errorf("NewEmail(%q).String() = %q, quer %q", tt.raw, email.String(), tt.want)
		}
	}
}

func TestNewEmailRejectsInvalidEmail(t *testing.T) {
	t.Parallel()

	tooLong := strings.Repeat("a", 60) + "@" + strings.Repeat("b", domain.MaxEmailLength-60) + ".com"
	invalid := []string{
		"", "   ", "ana", "@acme.com", "ana@", "ana@@acme.com", "ana@acme@com",
		"ana silva@acme.com", "ana@acme\n.com", "ana\x00@acme.com", "\xff@acme.com",
		strings.Repeat("a", domain.MaxEmailLocalLength+1) + "@acme.com",
		tooLong,
	}
	for _, raw := range invalid {
		if _, err := domain.NewEmail(raw); !errors.Is(err, domain.ErrInvalidEmail) {
			t.Errorf("NewEmail(%q) = %v, quer ErrInvalidEmail", raw, err)
		}
	}
}
