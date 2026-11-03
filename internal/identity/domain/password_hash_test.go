package domain_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

const encodedHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"

func TestParsePasswordHashKeepsEncodedValue(t *testing.T) {
	t.Parallel()

	hash, err := domain.ParsePasswordHash(encodedHash)
	if err != nil || hash.Encoded() != encodedHash {
		t.Errorf("ParsePasswordHash = %q, %v; quer %q", hash.Encoded(), err, encodedHash)
	}
}

func TestParsePasswordHashRejectsEmpty(t *testing.T) {
	t.Parallel()

	if _, err := domain.ParsePasswordHash(""); !errors.Is(err, domain.ErrInvalidPasswordHash) {
		t.Errorf("ParsePasswordHash(\"\") = %v, quer ErrInvalidPasswordHash", err)
	}
}

// Um hash vazado num log permite atacar a senha fora do servidor.
func TestPasswordHashIsRedactedWhenFormatted(t *testing.T) {
	t.Parallel()

	hash, err := domain.ParsePasswordHash(encodedHash)
	if err != nil {
		t.Fatalf("ParsePasswordHash: %v", err)
	}
	holder := struct{ Hash domain.PasswordHash }{hash}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, value := range []any{hash, &hash, holder} {
			if out := fmt.Sprintf(verb, value); strings.Contains(out, "aGFzaA") {
				t.Errorf("Sprintf(%q, %T) = %q, expõe o hash", verb, value, out)
			}
		}
	}
}
