package secret_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/secret"
)

// O segredo tem 32 bytes aleatórios em base64url sem padding (veja ADR 0008).
func TestNewSecretGenerates32RandomBytes(t *testing.T) {
	t.Parallel()

	first, err := secret.Generator{}.NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(first.Plaintext())
	if err != nil || len(raw) != 32 {
		t.Errorf("NewSecret decodifica em %d bytes, %v; quer 32 bytes em base64url", len(raw), err)
	}
	second, err := secret.Generator{}.NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	if first.Plaintext() == second.Plaintext() {
		t.Error("NewSecret repetiu o segredo")
	}
}

func parse(t *testing.T, plaintext string) domain.ClientSecret {
	t.Helper()

	s, err := domain.ParseClientSecret(plaintext)
	if err != nil {
		t.Fatalf("ParseClientSecret: %v", err)
	}
	return s
}

// O hash gravado diz o algoritmo, para que uma troca futura conviva com os
// hashes antigos. "abc" é o vetor de teste do FIPS 180-2.
func TestHashEncodesSHA256(t *testing.T) {
	t.Parallel()

	hash, err := secret.Hasher{}.Hash(parse(t, "abc"))
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	const want = "sha256$ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if hash.Encoded() != want {
		t.Errorf("Hash = %s, quer %s", hash.Encoded(), want)
	}
}

func TestVerifyAcceptsOnlyTheHashedSecret(t *testing.T) {
	t.Parallel()

	hasher := secret.Hasher{}
	hash, err := hasher.Hash(parse(t, "segredo-certo"))
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !hasher.Verify(hash, parse(t, "segredo-certo")) {
		t.Error("Verify recusou o segredo certo")
	}
	if hasher.Verify(hash, parse(t, "segredo-errado")) {
		t.Error("Verify aceitou o segredo errado")
	}
}

// Um hash de outro algoritmo ou corrompido nunca autentica, nem quando o
// resumo bate.
func TestVerifyRejectsForeignHashes(t *testing.T) {
	t.Parallel()

	hasher := secret.Hasher{}
	valid, err := hasher.Hash(parse(t, "abc"))
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	digest := strings.TrimPrefix(valid.Encoded(), "sha256$")
	for _, encoded := range []string{
		digest,
		"sha512$" + digest,
		"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$Y2hhdmU",
		"sha256$" + strings.ToUpper(digest),
		"sha256$" + digest + "00",
	} {
		hash, err := domain.ParseSecretHash(encoded)
		if err != nil {
			t.Fatalf("ParseSecretHash(%q): %v", encoded, err)
		}
		if hasher.Verify(hash, parse(t, "abc")) {
			t.Errorf("Verify aceitou o hash %q", encoded)
		}
	}
}
