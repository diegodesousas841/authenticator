package domain

import (
	"errors"
	"fmt"
	"time"
)

// redacted substitui a chave privada em qualquer formatação.
const redacted = "[REDACTED]"

var (
	// errEmptyPublicKey e errEmptySealedPrivateKey são invariantes: a
	// infraestrutura nunca deveria produzir uma chave vazia.
	errEmptyPublicKey        = errors.New("chave pública vazia")
	errEmptySealedPrivateKey = errors.New("chave privada cifrada vazia")
)

// Algorithm é o algoritmo JWS com que a chave assina.
type Algorithm string

// AlgorithmRS256 é o único algoritmo do perfil da v1, o que o OIDC exige de
// todo provider (veja ADR 0007).
const AlgorithmRS256 Algorithm = "RS256"

// ParseAlgorithm devolve raw como Algorithm, se ele fizer parte do perfil.
func ParseAlgorithm(raw string) (Algorithm, error) {
	if Algorithm(raw) != AlgorithmRS256 {
		return "", fmt.Errorf("algoritmo de assinatura fora do perfil: %q", raw)
	}
	return AlgorithmRS256, nil
}

// PublicKey é a parte pública da chave, como JWK em JSON. O domínio a trata
// como opaca: quem a monta é a infraestrutura.
type PublicKey struct {
	jwk []byte
}

// ParsePublicKey devolve jwk como PublicKey.
func ParsePublicKey(jwk []byte) (PublicKey, error) {
	if len(jwk) == 0 {
		return PublicKey{}, errEmptyPublicKey
	}
	return PublicKey{jwk: jwk}, nil
}

// JWK devolve a chave pública em JSON, como entra no /jwks.json.
func (k PublicKey) JWK() []byte {
	return k.jwk
}

// SealedPrivateKey é a chave privada cifrada com a chave mestra. O domínio a
// trata como opaca e nunca vê a chave em claro. Formatada, aparece como
// [REDACTED].
type SealedPrivateKey struct {
	ciphertext []byte
}

// ParseSealedPrivateKey devolve ciphertext como SealedPrivateKey.
func ParseSealedPrivateKey(ciphertext []byte) (SealedPrivateKey, error) {
	if len(ciphertext) == 0 {
		return SealedPrivateKey{}, errEmptySealedPrivateKey
	}
	return SealedPrivateKey{ciphertext: ciphertext}, nil
}

// Ciphertext devolve a chave cifrada, para gravar e para decifrar.
func (k SealedPrivateKey) Ciphertext() []byte {
	return k.ciphertext
}

func (SealedPrivateKey) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (SealedPrivateKey) GoString() string {
	return redacted
}

// KeyMaterial é o par recém-gerado, com a parte privada já cifrada.
type KeyMaterial struct {
	Algorithm Algorithm
	Public    PublicKey
	Private   SealedPrivateKey
}

// SigningKey é uma chave de assinatura do tenant. Ela é publicada no JWKS
// desde CreatedAt e assina tokens a partir de ActivatesAt, até que a próxima
// chave do tenant se torne ativa.
type SigningKey struct {
	ID          KeyID
	TenantID    TenantID
	Algorithm   Algorithm
	PublicKey   PublicKey
	PrivateKey  SealedPrivateKey
	CreatedAt   time.Time
	ActivatesAt time.Time
}
