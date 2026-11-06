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
	malformed := []string{
		"", "   ", "ana", "@acme.com", "ana@", "ana@@acme.com", "ana@acme@com",
		"ana silva@acme.com", "ana@acme\n.com", "ana\x00@acme.com", "\xff@acme.com",
	}
	for _, raw := range malformed {
		if _, err := domain.NewEmail(raw); !errors.Is(err, domain.ErrInvalidEmail) {
			t.Errorf("NewEmail(%q) = %v, quer ErrInvalidEmail", raw, err)
		}
	}
	for _, raw := range []string{tooLong, strings.Repeat("a", domain.MaxEmailLocalLength+1) + "@acme.com"} {
		if _, err := domain.NewEmail(raw); !errors.Is(err, domain.ErrEmailTooLong) {
			t.Errorf("NewEmail(%.20q) = %v, quer ErrEmailTooLong", raw, err)
		}
	}
}
