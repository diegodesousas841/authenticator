// Package application guarda os casos de uso de client e as portas de que
// precisam para persistir clients, gerar e transformar segredos em hash, gerar
// IDs e ler o relógio. As portas são implementadas na infraestrutura.
package application

import (
	"context"
	"errors"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// ErrTenantNotFound indica um tenant que não existe.
var ErrTenantNotFound = errors.New("tenant não encontrado")

// ClientCreator grava clients novos.
type ClientCreator interface {
	// Create grava client. Devolve ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, client domain.Client) error
}

// SecretGenerator gera segredos novos de client (veja ADR 0008).
type SecretGenerator interface {
	NewSecret() (domain.ClientSecret, error)
}

// SecretHasher transforma um segredo no hash que fica gravado.
type SecretHasher interface {
	Hash(secret domain.ClientSecret) (domain.SecretHash, error)
}

// IDGenerator gera IDs novos de client, que são também o client_id do OAuth.
type IDGenerator interface {
	NewID() (domain.ClientID, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
