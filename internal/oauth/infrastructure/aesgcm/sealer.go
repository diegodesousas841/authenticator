// Package aesgcm cifra as chaves privadas de assinatura com a chave mestra do
// ambiente, em AES-256-GCM (veja ADR 0007).
package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// MasterKeySize é o tamanho da chave mestra, 256 bits.
const MasterKeySize = 32

// formatV1 abre todo texto cifrado: é o que deixa trocar o algoritmo ou a
// chave mestra no futuro sem confundir as chaves já gravadas.
const formatV1 byte = 1

// additionalDataPrefix separa este uso da chave mestra de qualquer outro.
const additionalDataPrefix = "authenticator/oauth/signing-key/v1"

var errUnknownFormat = errors.New("formato de chave cifrada desconhecido")

// Sealer implementa application.KeySealer. O texto cifrado é o formato, o
// nonce aleatório e a chave cifrada com a etiqueta do GCM.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer monta o Sealer com a chave mestra, de MasterKeySize bytes.
func NewSealer(masterKey []byte) (Sealer, error) {
	if len(masterKey) != MasterKeySize {
		return Sealer{}, fmt.Errorf("chave mestra precisa ter %d bytes, tem %d", MasterKeySize, len(masterKey))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return Sealer{}, fmt.Errorf("montando o AES: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Sealer{}, fmt.Errorf("montando o GCM: %w", err)
	}
	return Sealer{aead: aead}, nil
}

// Seal cifra private. O tenant e a chave entram como dados associados: o texto
// cifrado copiado para outra linha do banco não abre.
func (s Sealer) Seal(tenantID domain.TenantID, id domain.KeyID, private application.PrivateKey) (domain.SealedPrivateKey, error) {
	nonce := make([]byte, s.aead.NonceSize())
	// rand.Read nunca falha desde o Go 1.24: sem entropia, o processo para.
	_, _ = rand.Read(nonce)
	prefix := append([]byte{formatV1}, nonce...)
	ciphertext := s.aead.Seal(prefix, nonce, private.Encoded(), additionalData(tenantID, id))
	sealed, err := domain.ParseSealedPrivateKey(ciphertext)
	if err != nil {
		return domain.SealedPrivateKey{}, fmt.Errorf("cifrando a chave %s: %w", id, err)
	}
	return sealed, nil
}

// Open decifra a chave id do tenant. Falha se o texto cifrado foi adulterado,
// é de outra linha ou foi cifrado com outra chave mestra.
func (s Sealer) Open(tenantID domain.TenantID, id domain.KeyID, sealed domain.SealedPrivateKey) (application.PrivateKey, error) {
	ciphertext := sealed.Ciphertext()
	if len(ciphertext) < 1+s.aead.NonceSize() || ciphertext[0] != formatV1 {
		return application.PrivateKey{}, fmt.Errorf("decifrando a chave %s: %w", id, errUnknownFormat)
	}
	nonce, body := ciphertext[1:1+s.aead.NonceSize()], ciphertext[1+s.aead.NonceSize():]
	plaintext, err := s.aead.Open(nil, nonce, body, additionalData(tenantID, id))
	if err != nil {
		return application.PrivateKey{}, fmt.Errorf("decifrando a chave %s: %w", id, err)
	}
	return application.NewPrivateKey(plaintext), nil
}

// additionalData prende o texto cifrado ao formato, ao tenant e à chave.
func additionalData(tenantID domain.TenantID, id domain.KeyID) []byte {
	return []byte(additionalDataPrefix + "|" + tenantID.String() + "|" + id.String())
}

// LoadSealer monta a cifra com a chave mestra da variável KEY_ENCRYPTION_KEY,
// em base64. Os erros nunca citam a chave.
func LoadSealer(encoded string) (Sealer, error) {
	if encoded == "" {
		return Sealer{}, errors.New("KEY_ENCRYPTION_KEY é obrigatório")
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Sealer{}, errors.New("KEY_ENCRYPTION_KEY precisa estar em base64")
	}
	sealer, err := NewSealer(key)
	if err != nil {
		return Sealer{}, fmt.Errorf("KEY_ENCRYPTION_KEY inválido: %w", err)
	}
	return sealer, nil
}
