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

var (
	// ErrClientNotFound indica um client que não existe no tenant.
	ErrClientNotFound = errors.New("client não encontrado")
	// ErrTenantNotFound indica um tenant que não existe.
	ErrTenantNotFound = errors.New("tenant não encontrado")
	// ErrClientConflict indica um client que outra requisição alterou entre a
	// leitura e a gravação.
	ErrClientConflict = errors.New("client alterado por outra requisição")
	// ErrInvalidClient indica uma autenticação de client recusada, sem dizer
	// o motivo: client inexistente, do tipo public ou segredo errado.
	ErrInvalidClient = errors.New("autenticação do client falhou")
)

// ClientCreator grava clients novos.
type ClientCreator interface {
	// Create grava client. Devolve ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, client domain.Client) error
}

// ClientFinder lê um client pelo ID.
type ClientFinder interface {
	// FindByID devolve o client id do tenant. Devolve ErrClientNotFound se
	// ele não existe ou é de outro tenant.
	FindByID(ctx context.Context, tenantID domain.TenantID, id domain.ClientID) (domain.Client, error)
}

// ClientLister lista os clients de um tenant em páginas.
type ClientLister interface {
	// List devolve até limit clients do tenant com ID maior que after, em
	// ordem crescente de ID. after zero começa do primeiro. Um tenant que não
	// existe não tem clients: a lista volta vazia.
	List(ctx context.Context, tenantID domain.TenantID, after domain.ClientID, limit int) ([]domain.Client, error)
}

// ClientUpdater lê um client e grava as mudanças.
type ClientUpdater interface {
	ClientFinder
	// Update grava client por cima do client com o mesmo ID no tenant, desde
	// que o gravado ainda tenha UpdatedAt igual a expectedUpdatedAt, o valor
	// lido antes da mudança. Grava nome, redirect URIs, segredos e UpdatedAt.
	// Devolve ErrClientNotFound se ele não existe e ErrClientConflict se outra
	// gravação o alterou desde a leitura.
	Update(ctx context.Context, client domain.Client, expectedUpdatedAt time.Time) error
}

// SecretGenerator gera segredos novos de client (veja ADR 0008).
type SecretGenerator interface {
	NewSecret() (domain.ClientSecret, error)
}

// SecretHasher transforma um segredo no hash que fica gravado.
type SecretHasher interface {
	Hash(secret domain.ClientSecret) (domain.SecretHash, error)
}

// SecretVerifier confere um segredo apresentado contra um hash gravado.
type SecretVerifier interface {
	// Verify diz se secret é o segredo de hash, comparando em tempo
	// constante.
	Verify(hash domain.SecretHash, secret domain.ClientSecret) bool
}

// IDGenerator gera IDs novos de client, que são também o client_id do OAuth.
type IDGenerator interface {
	NewID() (domain.ClientID, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
