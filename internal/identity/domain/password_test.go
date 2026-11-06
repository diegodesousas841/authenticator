package domain_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

const secret = "correct horse battery staple"

func TestNewPasswordKeepsValueAsTyped(t *testing.T) {
	t.Parallel()

	valid := []string{
		secret,
		"  espaços contam  ",
		strings.Repeat("ç", domain.MinPasswordLength),
		strings.Repeat("a", domain.MaxPasswordLength),
	}
	for _, raw := range valid {
		password, err := domain.NewPassword(raw)
		if err != nil {
			t.Errorf("NewPassword(%d caracteres): %v", len([]rune(raw)), err)
			continue
		}
		if password.Plaintext() != raw {
			t.Errorf("Plaintext() = %q, quer %q", password.Plaintext(), raw)
		}
	}
}

func TestNewPasswordRejectsInvalidPassword(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrPasswordTooShort},
		{strings.Repeat("a", domain.MinPasswordLength-1), domain.ErrPasswordTooShort},
		{strings.Repeat("a", domain.MaxPasswordLength+1), domain.ErrPasswordTooLong},
		{strings.Repeat("a", domain.MinPasswordLength) + "\n", domain.ErrPasswordInvalidCharacters},
		{strings.Repeat("a", domain.MinPasswordLength) + "\x00", domain.ErrPasswordInvalidCharacters},
		{strings.Repeat("a", domain.MinPasswordLength) + "\xff", domain.ErrPasswordInvalidCharacters},
	}
	for _, tt := range tests {
		raw := tt.raw
		_, err := domain.NewPassword(raw)
		if !errors.Is(err, tt.want) {
			t.Errorf("NewPassword(%d bytes) = %v, quer %v", len(raw), err, tt.want)
		}
		if raw != "" && err != nil && strings.Contains(err.Error(), raw) {
			t.Errorf("o erro de NewPassword repete a senha: %v", err)
		}
	}
}

// Uma senha impressa por engano, num log ou num erro, não pode aparecer.
func TestPasswordIsRedactedWhenFormatted(t *testing.T) {
	t.Parallel()

	password, err := domain.NewPassword(secret)
	if err != nil {
		t.Fatalf("NewPassword: %v", err)
	}
	holder := struct{ Password domain.Password }{password}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, value := range []any{password, &password, holder} {
			if out := fmt.Sprintf(verb, value); strings.Contains(out, secret) {
				t.Errorf("Sprintf(%q, %T) = %q, expõe a senha", verb, value, out)
			}
		}
	}
}
