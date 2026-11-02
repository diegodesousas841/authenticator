package domain

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxEmailLocalLength é o limite da parte antes do @ (RFC 5321).
	MaxEmailLocalLength = 64
	// MaxEmailLength é o limite de um endereço num caminho SMTP (RFC 5321).
	MaxEmailLength = 254
)

// ErrInvalidEmail indica um e-mail fora do formato aceito.
var ErrInvalidEmail = errors.New("e-mail inválido: use o formato nome@dominio, com até 254 caracteres")

// Email é o e-mail do usuário, único no tenant e usado no login. Fica em
// minúsculas: a RFC permite diferenciar maiúsculas na parte local, mas quase
// nenhum provedor faz isso, e "Ana@" e "ana@" como contas distintas seriam uma
// armadilha.
type Email struct {
	value string
}

// NewEmail tira os espaços das pontas de raw, passa para minúsculas, valida e
// o devolve como Email. A validação é só de forma: confirmar que o endereço
// existe exige enviar uma mensagem.
func NewEmail(raw string) (Email, error) {
	// ToLower troca bytes inválidos por U+FFFD, então o UTF-8 é conferido antes.
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if !utf8.ValidString(raw) || !validEmail(normalized) {
		return Email{}, fmt.Errorf("%w: %q", ErrInvalidEmail, raw)
	}
	return Email{value: normalized}, nil
}

func validEmail(email string) bool {
	local, domainPart, found := strings.Cut(email, "@")
	return found &&
		len(email) <= MaxEmailLength &&
		local != "" && len(local) <= MaxEmailLocalLength &&
		domainPart != "" && !strings.Contains(domainPart, "@") &&
		!strings.ContainsFunc(email, isSpaceOrControl)
}

func isSpaceOrControl(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r)
}

func (e Email) String() string {
	return e.value
}
