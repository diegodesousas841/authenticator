package domain

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"regexp"
)

// opaqueTokenPattern é um token de 256 bits em BASE64URL sem preenchimento: os
// 43 caracteres que a infraestrutura gera.
var opaqueTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// OpaqueToken é um valor aleatório que só o navegador ou o client guardam: os
// desafios e verificadores do login e do consentimento, os cookies do pedido e
// da sessão e o código de autorização (veja ADR 0010). O authenticator grava só
// o Hash. Formatado, aparece como [REDACTED].
type OpaqueToken struct {
	value string
}

// ParseOpaqueToken lê um token que veio de fora. Um token malformado nunca foi
// emitido, e quem chama o trata como desconhecido.
func ParseOpaqueToken(raw string) (OpaqueToken, bool) {
	if !opaqueTokenPattern.MatchString(raw) {
		return OpaqueToken{}, false
	}
	return OpaqueToken{value: raw}, true
}

// Reveal devolve o token, só para ir à URL, ao cookie ou à resposta.
func (t OpaqueToken) Reveal() string {
	return t.value
}

// Hash devolve o SHA-256 do token, a única forma em que ele é gravado. O token
// tem 256 bits aleatórios, então não precisa de um hash lento (veja ADR 0008).
func (t OpaqueToken) Hash() TokenHash {
	return TokenHash{value: sha256.Sum256([]byte(t.value))}
}

func (OpaqueToken) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (OpaqueToken) GoString() string {
	return redacted
}

// TokenHash é o SHA-256 de um OpaqueToken. O valor zero não é o hash de
// nenhum token.
type TokenHash struct {
	value [sha256.Size]byte
}

// ParseTokenHash lê um hash gravado.
func ParseTokenHash(raw []byte) (TokenHash, error) {
	if len(raw) != sha256.Size {
		return TokenHash{}, fmt.Errorf("hash de token com %d bytes, quer %d", len(raw), sha256.Size)
	}
	var hash TokenHash
	copy(hash.value[:], raw)
	return hash, nil
}

// Bytes devolve o hash para gravar.
func (h TokenHash) Bytes() []byte {
	return h.value[:]
}

// IsZero diz se o hash é o valor zero, de um token que não existe.
func (h TokenHash) IsZero() bool {
	return h == TokenHash{}
}

// Matches diz se os dois hashes são de um mesmo token não zero, em tempo
// constante.
func (h TokenHash) Matches(other TokenHash) bool {
	return !h.IsZero() && subtle.ConstantTimeCompare(h.value[:], other.value[:]) == 1
}

// String abrevia o hash para logs, sem deixar reconstruir nada.
func (h TokenHash) String() string {
	return base64.RawURLEncoding.EncodeToString(h.value[:4])
}
