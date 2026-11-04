package domain

import (
	"errors"
	"time"
)

// MaxClientSecretLength recusa segredos absurdos antes de qualquer hash. O
// servidor gera segredos bem menores (veja ADR 0008).
const MaxClientSecretLength = 256

// redacted substitui segredos e hashes em qualquer formatação.
const redacted = "[REDACTED]"

var (
	// ErrInvalidClientSecret indica um segredo vazio ou longo demais. A
	// mensagem nunca repete o segredo.
	ErrInvalidClientSecret = errors.New("segredo de client inválido")
	// ErrInvalidSecretHash indica um hash de segredo vazio.
	ErrInvalidSecretHash = errors.New("hash de segredo de client vazio")
)

// ClientSecret é o segredo em texto: o que o servidor gera e mostra uma vez, e
// o que o client apresenta no /token. Formatado, aparece como [REDACTED].
type ClientSecret struct {
	value string
}

// ParseClientSecret valida raw e o devolve como ClientSecret.
func ParseClientSecret(raw string) (ClientSecret, error) {
	if raw == "" || len(raw) > MaxClientSecretLength {
		return ClientSecret{}, ErrInvalidClientSecret
	}
	return ClientSecret{value: raw}, nil
}

// Plaintext devolve o segredo em texto, só para quem calcula o hash ou o
// mostra na criação e na rotação.
func (s ClientSecret) Plaintext() string {
	return s.value
}

func (ClientSecret) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (ClientSecret) GoString() string {
	return redacted
}

// SecretHash é o hash do segredo, codificado pela infraestrutura. O domínio o
// trata como opaco. Formatado, aparece como [REDACTED].
type SecretHash struct {
	value string
}

// ParseSecretHash devolve encoded como SecretHash.
func ParseSecretHash(encoded string) (SecretHash, error) {
	if encoded == "" {
		return SecretHash{}, ErrInvalidSecretHash
	}
	return SecretHash{value: encoded}, nil
}

// Encoded devolve o hash codificado, para gravar e para comparar.
func (h SecretHash) Encoded() string {
	return h.value
}

func (SecretHash) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (SecretHash) GoString() string {
	return redacted
}

// Secret é um segredo guardado. ExpiresAt zero quer dizer que ele não expira:
// é o segredo atual. O anterior a uma rotação expira no fim do período de
// graça.
type Secret struct {
	Hash      SecretHash
	ExpiresAt time.Time
}

// ValidAt diz se o segredo ainda autentica em now.
func (s Secret) ValidAt(now time.Time) bool {
	return s.ExpiresAt.IsZero() || now.Before(s.ExpiresAt)
}
