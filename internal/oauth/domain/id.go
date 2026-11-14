// Package domain guarda as regras do protocolo OAuth do authenticator (veja ADR
// 0007), a começar pelas chaves de assinatura de cada tenant e pela rotação
// delas.
package domain

import (
	"fmt"
	"regexp"
)

// uuidPattern aceita só a forma canônica de um UUID, em minúsculas, para que
// um mesmo ID tenha uma única representação em URLs e no banco.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const (
	// ErrInvalidTenantID indica um ID de tenant fora da forma canônica de UUID.
	ErrInvalidTenantID Error = "invalid_tenant_id"
	// ErrInvalidKeyID indica um ID de chave fora da forma canônica de UUID.
	ErrInvalidKeyID Error = "invalid_key_id"
)

// TenantID identifica o tenant dono das chaves. É o mesmo ID do contexto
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

// KeyID identifica uma chave de assinatura. É também o kid do JWK e do
// cabeçalho dos tokens. Quem gera o valor é a infraestrutura; o domínio só o
// valida.
type KeyID struct {
	value string
}

// ParseKeyID valida raw e o devolve como KeyID.
func ParseKeyID(raw string) (KeyID, error) {
	if !uuidPattern.MatchString(raw) {
		return KeyID{}, fmt.Errorf("%w: %q", ErrInvalidKeyID, raw)
	}
	return KeyID{value: raw}, nil
}

func (id KeyID) String() string {
	return id.value
}
