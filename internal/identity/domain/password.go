package domain

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MinPasswordLength é o mínimo do NIST SP 800-63B-4 para senha usada como
	// único fator, o caso da v1, que não tem MFA.
	MinPasswordLength = 15
	// MaxPasswordLength só recusa entradas absurdas: o NIST pede para aceitar
	// ao menos 64 caracteres.
	MaxPasswordLength = 128
)

// redacted substitui senhas e hashes em qualquer formatação.
const redacted = "[REDACTED]"

// Erros de uma senha fora da política. Nenhum deles repete a senha.
const (
	// ErrPasswordTooShort indica uma senha com menos de MinPasswordLength
	// caracteres.
	ErrPasswordTooShort Error = "password_too_short"
	// ErrPasswordTooLong indica uma senha com mais de MaxPasswordLength
	// caracteres.
	ErrPasswordTooLong Error = "password_too_long"
	// ErrPasswordInvalidCharacters indica uma senha com caracteres de controle
	// ou UTF-8 inválido.
	ErrPasswordInvalidCharacters Error = "password_invalid_characters"
)

// Password é a senha em texto, como foi digitada: espaços contam e não há
// regras de composição, como recomenda o NIST. Formatada, aparece como
// [REDACTED], para não vazar em logs nem em erros.
type Password struct {
	value string
}

// NewPassword valida raw e o devolve como Password.
func NewPassword(raw string) (Password, error) {
	length := utf8.RuneCountInString(raw)
	switch {
	case length < MinPasswordLength:
		return Password{}, ErrPasswordTooShort
	case length > MaxPasswordLength:
		return Password{}, ErrPasswordTooLong
	case !utf8.ValidString(raw) || strings.ContainsFunc(raw, unicode.IsControl):
		return Password{}, ErrPasswordInvalidCharacters
	}
	return Password{value: raw}, nil
}

// Plaintext devolve a senha em texto, só para quem calcula ou confere o hash.
func (p Password) Plaintext() string {
	return p.value
}

func (Password) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (Password) GoString() string {
	return redacted
}
