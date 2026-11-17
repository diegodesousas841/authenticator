// Package idgen gera os IDs de oauth.
package idgen

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"uuid"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// IDs implementa application.KeyIDGenerator e application.TokenIDGenerator com
// UUIDv7, que cresce na ordem de geração, como as chaves de um tenant.
type IDs struct{}

// NewKeyID devolve um ID novo de chave.
func (IDs) NewKeyID() (domain.KeyID, error) {
	id, err := domain.ParseKeyID(uuid.NewV7().String())
	if err != nil {
		return domain.KeyID{}, fmt.Errorf("gerando ID de chave: %w", err)
	}
	return id, nil
}

// NewTokenID devolve o jti de um token novo.
func (IDs) NewTokenID() (domain.TokenID, error) {
	id, err := domain.ParseTokenID(uuid.NewV7().String())
	if err != nil {
		return domain.TokenID{}, fmt.Errorf("gerando jti: %w", err)
	}
	return id, nil
}

// NewRequestID devolve um ID novo de pedido de autorização.
func (IDs) NewRequestID() (domain.RequestID, error) {
	id, err := domain.ParseRequestID(uuid.NewV7().String())
	if err != nil {
		return domain.RequestID{}, fmt.Errorf("gerando ID de pedido: %w", err)
	}
	return id, nil
}

// NewFamilyID devolve um ID novo de família de refresh.
func (IDs) NewFamilyID() (domain.FamilyID, error) {
	id, err := domain.ParseFamilyID(uuid.NewV7().String())
	if err != nil {
		return domain.FamilyID{}, fmt.Errorf("gerando ID de família de refresh: %w", err)
	}
	return id, nil
}

// opaqueTokenBytes são os 256 bits aleatórios de um token opaco (veja ADR
// 0010).
const opaqueTokenBytes = 32

// Tokens implementa application.OpaqueTokenGenerator com crypto/rand.
type Tokens struct{}

// NewOpaqueToken devolve 256 bits aleatórios em BASE64URL sem preenchimento.
func (Tokens) NewOpaqueToken() (domain.OpaqueToken, error) {
	raw := make([]byte, opaqueTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return domain.OpaqueToken{}, fmt.Errorf("gerando token opaco: %w", err)
	}
	token, ok := domain.ParseOpaqueToken(base64.RawURLEncoding.EncodeToString(raw))
	if !ok {
		return domain.OpaqueToken{}, errors.New("token opaco gerado fora do formato")
	}
	return token, nil
}
