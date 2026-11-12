package domain_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func TestParseAlgorithmAcceptsRS256(t *testing.T) {
	t.Parallel()

	alg, err := domain.ParseAlgorithm("RS256")
	if err != nil || alg != domain.AlgorithmRS256 {
		t.Errorf("ParseAlgorithm(RS256) = %q, %v", alg, err)
	}
}

func TestParseAlgorithmRejectsUnsupported(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "none", "HS256", "rs256"} {
		if _, err := domain.ParseAlgorithm(raw); err == nil {
			t.Errorf("ParseAlgorithm(%q) aceitou um algoritmo fora do perfil", raw)
		}
	}
}

func TestParsePublicKeyRejectsEmpty(t *testing.T) {
	t.Parallel()

	if _, err := domain.ParsePublicKey(nil); err == nil {
		t.Error("ParsePublicKey(nil) aceitou uma chave vazia")
	}
	jwk := []byte(`{"kty":"RSA"}`)
	key, err := domain.ParsePublicKey(jwk)
	if err != nil || string(key.JWK()) != string(jwk) {
		t.Errorf("ParsePublicKey = %q, %v", key.JWK(), err)
	}
}

func TestParseSealedPrivateKeyRejectsEmpty(t *testing.T) {
	t.Parallel()

	if _, err := domain.ParseSealedPrivateKey(nil); err == nil {
		t.Error("ParseSealedPrivateKey(nil) aceitou uma chave vazia")
	}
	key, err := domain.ParseSealedPrivateKey([]byte("cifrada"))
	if err != nil || string(key.Ciphertext()) != "cifrada" {
		t.Errorf("ParseSealedPrivateKey = %q, %v", key.Ciphertext(), err)
	}
}

func TestSealedPrivateKeyIsRedactedWhenFormatted(t *testing.T) {
	t.Parallel()

	key, err := domain.ParseSealedPrivateKey([]byte("cifrada"))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, key); strings.Contains(out, "cifrada") {
			t.Errorf("Sprintf(%s) = %q, expõe a chave cifrada", verb, out)
		}
	}
}
