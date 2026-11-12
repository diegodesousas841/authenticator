package aesgcm_test

import (
	"bytes"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/aesgcm"
)

const (
	tenantA = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	tenantB = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"
	keyOne  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	keyTwo  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
)

var plaintext = []byte("chave privada em PKCS#8")

func masterKey(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, aesgcm.MasterKeySize)
}

func mustSealer(t *testing.T, key []byte) aesgcm.Sealer {
	t.Helper()
	sealer, err := aesgcm.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return sealer
}

func ids(t *testing.T, tenant, key string) (domain.TenantID, domain.KeyID) {
	t.Helper()
	tenantID, err := domain.ParseTenantID(tenant)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := domain.ParseKeyID(key)
	if err != nil {
		t.Fatal(err)
	}
	return tenantID, keyID
}

func seal(t *testing.T, sealer aesgcm.Sealer) domain.SealedPrivateKey {
	t.Helper()
	tenantID, keyID := ids(t, tenantA, keyOne)
	sealed, err := sealer.Seal(tenantID, keyID, application.NewPrivateKey(plaintext))
	if err != nil {
		t.Fatalf("Seal = %v", err)
	}
	return sealed
}

func TestNewSealerRequiresA256BitMasterKey(t *testing.T) {
	t.Parallel()

	for _, size := range []int{0, 16, 31, 33} {
		if _, err := aesgcm.NewSealer(make([]byte, size)); err == nil {
			t.Errorf("NewSealer aceitou chave mestra de %d bytes", size)
		}
	}
}

func TestOpenRecoversTheSealedKey(t *testing.T) {
	t.Parallel()

	sealer := mustSealer(t, masterKey(1))
	sealed := seal(t, sealer)
	if bytes.Contains(sealed.Ciphertext(), plaintext) {
		t.Fatal("a chave cifrada contém a chave em claro")
	}

	tenantID, keyID := ids(t, tenantA, keyOne)
	opened, err := sealer.Open(tenantID, keyID, sealed)
	if err != nil || !bytes.Equal(opened.Encoded(), plaintext) {
		t.Errorf("Open = %q, %v, quer a chave original", opened.Encoded(), err)
	}
}

func TestSealUsesAFreshNonceEachTime(t *testing.T) {
	t.Parallel()

	sealer := mustSealer(t, masterKey(1))
	if bytes.Equal(seal(t, sealer).Ciphertext(), seal(t, sealer).Ciphertext()) {
		t.Error("a mesma chave cifrada duas vezes resultou no mesmo texto cifrado")
	}
}

func TestOpenRefusesTheKeyOfAnotherRow(t *testing.T) {
	t.Parallel()

	sealer := mustSealer(t, masterKey(1))
	sealed := seal(t, sealer)

	for _, tt := range []struct{ name, tenant, key string }{
		{"outro tenant", tenantB, keyOne},
		{"outra chave", tenantA, keyTwo},
	} {
		tenantID, keyID := ids(t, tt.tenant, tt.key)
		if _, err := sealer.Open(tenantID, keyID, sealed); err == nil {
			t.Errorf("%s: Open abriu a chave cifrada de outra linha", tt.name)
		}
	}
}

func TestOpenRefusesTamperedCiphertextOrAnotherMasterKey(t *testing.T) {
	t.Parallel()

	sealer := mustSealer(t, masterKey(1))
	sealed := seal(t, sealer)
	tenantID, keyID := ids(t, tenantA, keyOne)

	tampered := bytes.Clone(sealed.Ciphertext())
	tampered[len(tampered)-1] ^= 1
	tamperedKey, err := domain.ParseSealedPrivateKey(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.Open(tenantID, keyID, tamperedKey); err == nil {
		t.Error("Open abriu um texto cifrado adulterado")
	}
	if _, err := mustSealer(t, masterKey(2)).Open(tenantID, keyID, sealed); err == nil {
		t.Error("Open abriu com outra chave mestra")
	}
}

func TestOpenRefusesUnknownFormat(t *testing.T) {
	t.Parallel()

	sealer := mustSealer(t, masterKey(1))
	sealed := bytes.Clone(seal(t, sealer).Ciphertext())
	sealed[0] = 0xff
	unknown, err := domain.ParseSealedPrivateKey(sealed)
	if err != nil {
		t.Fatal(err)
	}
	tenantID, keyID := ids(t, tenantA, keyOne)
	if _, err := sealer.Open(tenantID, keyID, unknown); err == nil {
		t.Error("Open abriu um formato desconhecido")
	}
}

func TestOpenRefusesTruncatedCiphertext(t *testing.T) {
	t.Parallel()

	truncated, err := domain.ParseSealedPrivateKey([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	tenantID, keyID := ids(t, tenantA, keyOne)
	if _, err := mustSealer(t, masterKey(1)).Open(tenantID, keyID, truncated); err == nil {
		t.Error("Open abriu um texto cifrado truncado")
	}
}
