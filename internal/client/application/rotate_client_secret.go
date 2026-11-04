package application

import (
	"context"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// RotateClientSecretInput pede um segredo novo para o client. Grace é por
// quanto tempo o segredo atual continua valendo; nil usa
// domain.DefaultSecretGrace.
type RotateClientSecretInput struct {
	TenantID string
	ID       string
	Grace    *time.Duration
}

// RotateClientSecretOutput é o client, o segredo novo em texto, que só sai
// aqui, e até quando o anterior vale. PreviousSecretExpiresAt fica zero
// quando o anterior parou de valer na hora.
type RotateClientSecretOutput struct {
	Client                  ClientOutput
	Secret                  string
	PreviousSecretExpiresAt time.Time
}

// RotateClientSecret troca o segredo de um client do tipo confidential, com
// período de graça para o anterior (veja ADR 0008).
type RotateClientSecret struct {
	clients ClientUpdater
	secrets SecretGenerator
	hasher  SecretHasher
	clock   Clock
}

// NewRotateClientSecret monta o caso de uso.
func NewRotateClientSecret(clients ClientUpdater, secrets SecretGenerator, hasher SecretHasher, clock Clock) *RotateClientSecret {
	return &RotateClientSecret{clients: clients, secrets: secrets, hasher: hasher, clock: clock}
}

// Execute gera o segredo novo e grava a rotação. Devolve
// domain.ErrInvalidTenantID, domain.ErrInvalidClientID,
// domain.ErrPublicClientSecret, domain.ErrInvalidSecretGrace,
// ErrClientNotFound ou ErrClientConflict, embrulhados.
func (uc *RotateClientSecret) Execute(ctx context.Context, in RotateClientSecretInput) (RotateClientSecretOutput, error) {
	grace := domain.DefaultSecretGrace
	if in.Grace != nil {
		grace = *in.Grace
	}
	var secret domain.ClientSecret
	client, err := changeClient(ctx, uc.clients, in.TenantID, in.ID, func(client *domain.Client) error {
		var hash domain.SecretHash
		var err error
		if secret, hash, err = newSecret(uc.secrets, uc.hasher); err != nil {
			return err
		}
		return client.RotateSecret(hash, uc.clock.Now(), grace)
	})
	if err != nil {
		return RotateClientSecretOutput{}, fmt.Errorf("rotacionando o segredo: %w", err)
	}

	out := RotateClientSecretOutput{Client: toClientOutput(client), Secret: secret.Plaintext()}
	if len(client.Secrets) > 1 {
		out.PreviousSecretExpiresAt = client.Secrets[1].ExpiresAt
	}
	return out, nil
}
