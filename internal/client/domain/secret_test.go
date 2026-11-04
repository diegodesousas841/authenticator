package domain_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const (
	issuedValue = "Zq3vK8xWmP2rT7yLb9nH4cFd6sJ1gA5eU0oIiR8wXk"
	hashValue   = "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea"
)

func TestParseClientSecretKeepsValue(t *testing.T) {
	t.Parallel()

	secret, err := domain.ParseClientSecret(issuedValue)
	if err != nil || secret.Plaintext() != issuedValue {
		t.Errorf("ParseClientSecret = %v; quer o segredo como veio", err)
	}
}

func TestParseClientSecretRejectsEmptyAndTooLong(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", strings.Repeat("a", domain.MaxClientSecretLength+1)} {
		if _, err := domain.ParseClientSecret(raw); !errors.Is(err, domain.ErrInvalidClientSecret) {
			t.Errorf("ParseClientSecret(%d bytes) = %v, quer ErrInvalidClientSecret", len(raw), err)
		}
	}
}

func TestParseSecretHashRejectsEmpty(t *testing.T) {
	t.Parallel()

	if hash, err := domain.ParseSecretHash(hashValue); err != nil || hash.Encoded() != hashValue {
		t.Errorf("ParseSecretHash = %v; quer o hash como veio", err)
	}
	if _, err := domain.ParseSecretHash(""); !errors.Is(err, domain.ErrInvalidSecretHash) {
		t.Errorf("ParseSecretHash(\"\") = %v, quer ErrInvalidSecretHash", err)
	}
}

// Segredo e hash impressos por engano, num log ou num erro, não podem
// aparecer.
func TestSecretAndHashAreRedactedWhenFormatted(t *testing.T) {
	t.Parallel()

	secret, err := domain.ParseClientSecret(issuedValue)
	if err != nil {
		t.Fatalf("ParseClientSecret: %v", err)
	}
	hash, err := domain.ParseSecretHash(hashValue)
	if err != nil {
		t.Fatalf("ParseSecretHash: %v", err)
	}
	holder := struct {
		Secret domain.ClientSecret
		Hash   domain.SecretHash
	}{secret, hash}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, value := range []any{secret, &secret, hash, &hash, holder} {
			out := fmt.Sprintf(verb, value)
			if strings.Contains(out, issuedValue) || strings.Contains(out, hashValue) {
				t.Errorf("Sprintf(%q, %T) = %q, expõe o segredo ou o hash", verb, value, out)
			}
		}
	}
}
