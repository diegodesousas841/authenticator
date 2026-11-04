package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const (
	// DefaultClientLimit é o tamanho da página quando o pedido não diz.
	DefaultClientLimit = 50
	// MaxClientLimit limita a página.
	MaxClientLimit = 100
)

// ErrInvalidPagination indica um cursor que não é ID de client ou um limite
// negativo.
var ErrInvalidPagination = errors.New("paginação inválida: o cursor precisa ser um ID de client e o limite não pode ser negativo")

// ListClientsInput pede uma página de clients do tenant: os de ID maior que
// After, até Limit. Limit zero usa DefaultClientLimit, e acima de
// MaxClientLimit é reduzido a ele.
type ListClientsInput struct {
	TenantID string
	After    string
	Limit    int
}

// ListClientsOutput é uma página de clients, em ordem de ID, que é a ordem de
// criação. Next é o After da próxima página, ou vazio quando esta é a última.
type ListClientsOutput struct {
	Clients []ClientOutput
	Next    string
}

// ListClients lista os clients de um tenant, página a página.
type ListClients struct {
	clients ClientLister
}

// NewListClients monta o caso de uso.
func NewListClients(clients ClientLister) *ListClients {
	return &ListClients{clients: clients}
}

// Execute devolve a página pedida. Devolve domain.ErrInvalidTenantID ou
// ErrInvalidPagination, embrulhados.
func (uc *ListClients) Execute(ctx context.Context, in ListClientsInput) (ListClientsOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ListClientsOutput{}, fmt.Errorf("listando clients: %w", err)
	}
	after, limit, err := clientPage(in)
	if err != nil {
		return ListClientsOutput{}, fmt.Errorf("listando clients do tenant %s: %w", tenantID, err)
	}

	// Pede um client a mais só para saber se existe a próxima página.
	clients, err := uc.clients.List(ctx, tenantID, after, limit+1)
	if err != nil {
		return ListClientsOutput{}, fmt.Errorf("listando clients do tenant %s: %w", tenantID, err)
	}

	out := ListClientsOutput{Clients: make([]ClientOutput, 0, min(len(clients), limit))}
	if len(clients) > limit {
		clients = clients[:limit]
		out.Next = clients[limit-1].ID.String()
	}
	for _, client := range clients {
		out.Clients = append(out.Clients, toClientOutput(client))
	}
	return out, nil
}

func clientPage(in ListClientsInput) (domain.ClientID, int, error) {
	var after domain.ClientID
	if in.After != "" {
		parsed, err := domain.ParseClientID(in.After)
		if err != nil {
			return domain.ClientID{}, 0, fmt.Errorf("%w: %w", ErrInvalidPagination, err)
		}
		after = parsed
	}
	switch {
	case in.Limit < 0:
		return domain.ClientID{}, 0, ErrInvalidPagination
	case in.Limit == 0:
		return after, DefaultClientLimit, nil
	default:
		return after, min(in.Limit, MaxClientLimit), nil
	}
}
