// Package domain guarda as regras de um usuário: os IDs, o e-mail que o
// identifica no tenant, o nome de exibição e a senha, que só existe em texto
// até virar hash.
package domain

import (
	"errors"
	"fmt"
	"regexp"
)

// uuidPattern aceita só a forma canônica de um UUID, em minúsculas, para que
// um mesmo ID tenha uma única representação em URLs e no banco.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var (
	// ErrInvalidUserID indica um ID de usuário fora da forma canônica de UUID.
	ErrInvalidUserID = errors.New("ID de usuário inválido: use um UUID em minúsculas")
	// ErrInvalidTenantID indica um ID de tenant fora da forma canônica de UUID.
	ErrInvalidTenantID = errors.New("ID de tenant inválido: use um UUID em minúsculas")
)

// UserID identifica o usuário dentro do tenant. Quem gera o valor é a
// infraestrutura; o domínio só o valida.
type UserID struct {
	value string
}

// ParseUserID valida raw e o devolve como UserID.
func ParseUserID(raw string) (UserID, error) {
	if !uuidPattern.MatchString(raw) {
		return UserID{}, fmt.Errorf("%w: %q", ErrInvalidUserID, raw)
	}
	return UserID{value: raw}, nil
}

func (id UserID) String() string {
	return id.value
}

// TenantID identifica o tenant dono do usuário. É o mesmo ID do contexto
// tenant, mas tipado aqui: um contexto não importa o domínio de outro.
type TenantID struct {
	value string
}

// ParseTenantID valida raw e o devolve como TenantID.
func ParseTenantID(raw string) (TenantID, error) {
	if !uuidPattern.MatchString(raw) {
		return TenantID{}, fmt.Errorf("%w: %q", ErrInvalidTenantID, raw)
	}
	return TenantID{value: raw}, nil
}

func (id TenantID) String() string {
	return id.value
}
