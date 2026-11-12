package jose_test

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"testing"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/jose"
)

const keyID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"

func generate(t *testing.T) (domain.PublicKey, []byte) {
	t.Helper()
	id, err := domain.ParseKeyID(keyID)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := jose.NewGenerator().Generate(id, domain.AlgorithmRS256)
	if err != nil {
		t.Fatalf("Generate = %v", err)
	}
	return public, private.Encoded()
}

func TestGeneratePublishesAPublicSigningJWK(t *testing.T) {
	t.Parallel()

	public, _ := generate(t)

	var jwk gojose.JSONWebKey
	if err := json.Unmarshal(public.JWK(), &jwk); err != nil {
		t.Fatalf("o JWK público não é um JWK: %v", err)
	}
	if !jwk.IsPublic() {
		t.Error("o JWK público carrega material privado")
	}
	if jwk.KeyID != keyID || jwk.Algorithm != "RS256" || jwk.Use != "sig" {
		t.Errorf("JWK com kid %q, alg %q e use %q, quer %s, RS256 e sig", jwk.KeyID, jwk.Algorithm, jwk.Use, keyID)
	}
	rsaKey, ok := jwk.Key.(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() != jose.RSAKeyBits {
		t.Errorf("JWK com chave %T, quer RSA de %d bits", jwk.Key, jose.RSAKeyBits)
	}
}

func TestGenerateEncodesThePrivateKeyOfThePublishedPair(t *testing.T) {
	t.Parallel()

	public, encoded := generate(t)

	parsed, err := x509.ParsePKCS8PrivateKey(encoded)
	if err != nil {
		t.Fatalf("a chave privada não é PKCS#8: %v", err)
	}
	private, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("chave privada %T, quer RSA", parsed)
	}
	var jwk gojose.JSONWebKey
	if err := json.Unmarshal(public.JWK(), &jwk); err != nil {
		t.Fatal(err)
	}
	if !private.PublicKey.Equal(jwk.Key) {
		t.Error("a chave privada não pertence ao JWK publicado")
	}
}

func TestGenerateRejectsAlgorithmsOutsideTheProfile(t *testing.T) {
	t.Parallel()

	id, err := domain.ParseKeyID(keyID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := jose.NewGenerator().Generate(id, domain.Algorithm("HS256")); err == nil {
		t.Error("Generate aceitou HS256")
	}
}
