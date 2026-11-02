package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

const (
	// DefaultUserLimit é o tamanho da página quando o pedido não diz.
	DefaultUserLimit = 50
	// MaxUserLimit limita a página.
	MaxUserLimit = 100
)

// ErrInvalidPagination indica um cursor que não é ID de usuário ou um limite
// negativo.
var ErrInvalidPagination = errors.New("paginação inválida: o cursor precisa ser um ID de usuário e o limite não pode ser negativo")

// ListUsersInput pede uma página de usuários do tenant: os de ID maior que
// After, até Limit. Limit zero usa DefaultUserLimit, e acima de MaxUserLimit é
// reduzido a ele.
type ListUsersInput struct {
	TenantID string
	After    string
	Limit    int
}

// ListUsersOutput é uma página de usuários, em ordem de ID, que é a ordem de
// criação. Next é o After da próxima página, ou vazio quando esta é a última.
type ListUsersOutput struct {
	Users []UserOutput
	Next  string
}

// ListUsers lista os usuários de um tenant, página a página. O cursor é o ID,
// e não o e-mail, para que dados pessoais não fiquem em URLs e logs.
type ListUsers struct {
	users UserLister
}

// NewListUsers monta o caso de uso.
func NewListUsers(users UserLister) *ListUsers {
	return &ListUsers{users: users}
}

// Execute devolve a página pedida. Devolve domain.ErrInvalidTenantID ou
// ErrInvalidPagination, embrulhados.
func (uc *ListUsers) Execute(ctx context.Context, in ListUsersInput) (ListUsersOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ListUsersOutput{}, fmt.Errorf("listando usuários: %w", err)
	}
	after, limit, err := userPage(in)
	if err != nil {
		return ListUsersOutput{}, fmt.Errorf("listando usuários do tenant %s: %w", tenantID, err)
	}

	// Pede um usuário a mais só para saber se existe a próxima página.
	users, err := uc.users.List(ctx, tenantID, after, limit+1)
	if err != nil {
		return ListUsersOutput{}, fmt.Errorf("listando usuários do tenant %s: %w", tenantID, err)
	}

	out := ListUsersOutput{Users: make([]UserOutput, 0, min(len(users), limit))}
	if len(users) > limit {
		users = users[:limit]
		out.Next = users[limit-1].ID.String()
	}
	for _, user := range users {
		out.Users = append(out.Users, toUserOutput(user))
	}
	return out, nil
}

func userPage(in ListUsersInput) (domain.UserID, int, error) {
	var after domain.UserID
	if in.After != "" {
		parsed, err := domain.ParseUserID(in.After)
		if err != nil {
			return domain.UserID{}, 0, fmt.Errorf("%w: %w", ErrInvalidPagination, err)
		}
		after = parsed
	}
	switch {
	case in.Limit < 0:
		return domain.UserID{}, 0, ErrInvalidPagination
	case in.Limit == 0:
		return after, DefaultUserLimit, nil
	default:
		return after, min(in.Limit, MaxUserLimit), nil
	}
}
