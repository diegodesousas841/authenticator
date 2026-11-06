// Package application guarda os casos de uso de access e as portas de que
// precisam para persistir APIs, papéis e atribuições, conferir os sujeitos,
// gerar IDs e ler o relógio. As portas são implementadas na infraestrutura.
package application

import (
	"context"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const (
	// ErrTenantNotFound indica um tenant que não existe.
	ErrTenantNotFound domain.Error = "tenant_not_found"
	// ErrAPINotFound indica uma API que não existe no tenant.
	ErrAPINotFound domain.Error = "api_not_found"
	// ErrAudienceTaken indica um audience já usado por outra API do tenant.
	ErrAudienceTaken domain.Error = "audience_taken"
	// ErrAPIConflict indica uma API que outra requisição alterou entre a
	// leitura e a gravação.
	ErrAPIConflict domain.Error = "api_conflict"
	// ErrRoleNotFound indica um papel que não existe no tenant.
	ErrRoleNotFound domain.Error = "role_not_found"
	// ErrRoleNameTaken indica um nome já usado por outro papel do tenant.
	ErrRoleNameTaken domain.Error = "role_name_taken"
	// ErrRoleConflict indica um papel que outra requisição alterou entre a
	// leitura e a gravação.
	ErrRoleConflict domain.Error = "role_conflict"
	// ErrUnknownPermission indica uma permissão que a API não declara.
	ErrUnknownPermission domain.Error = "unknown_permission"
)

// APICreator grava APIs novas.
type APICreator interface {
	// Create grava api. Devolve ErrAudienceTaken se o audience já existe no
	// tenant e ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, api domain.API) error
}

// APIFinder lê uma API pelo ID.
type APIFinder interface {
	// FindByID devolve a API id do tenant. Devolve ErrAPINotFound se ela não
	// existe ou é de outro tenant.
	FindByID(ctx context.Context, tenantID domain.TenantID, id domain.APIID) (domain.API, error)
}

// APILister lista as APIs de um tenant em páginas.
type APILister interface {
	// List devolve até limit APIs do tenant com ID maior que after, em ordem
	// crescente de ID. after zero começa da primeira.
	List(ctx context.Context, tenantID domain.TenantID, after domain.APIID, limit int) ([]domain.API, error)
}

// APIUpdater lê uma API e grava as mudanças.
type APIUpdater interface {
	APIFinder
	// Update grava as permissões e o UpdatedAt de api, desde que a gravada
	// ainda tenha UpdatedAt igual a expectedUpdatedAt. Devolve ErrAPINotFound
	// se ela não existe e ErrAPIConflict se outra gravação a alterou.
	Update(ctx context.Context, api domain.API, expectedUpdatedAt time.Time) error
}

// APIIDGenerator gera IDs novos de API.
type APIIDGenerator interface {
	NewAPIID() (domain.APIID, error)
}

// RoleCreator grava papéis novos.
type RoleCreator interface {
	// Create grava role. Devolve ErrRoleNameTaken se o nome já existe no
	// tenant e ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, role domain.Role) error
}

// RoleFinder lê um papel pelo ID.
type RoleFinder interface {
	// FindByID devolve o papel id do tenant. Devolve ErrRoleNotFound se ele
	// não existe ou é de outro tenant.
	FindByID(ctx context.Context, tenantID domain.TenantID, id domain.RoleID) (domain.Role, error)
}

// RoleLister lista os papéis de um tenant em páginas.
type RoleLister interface {
	// List devolve até limit papéis do tenant com ID maior que after, em ordem
	// crescente de ID. after zero começa do primeiro.
	List(ctx context.Context, tenantID domain.TenantID, after domain.RoleID, limit int) ([]domain.Role, error)
}

// RoleUpdater lê um papel e grava as mudanças.
type RoleUpdater interface {
	RoleFinder
	// Update grava o nome, as permissões e o UpdatedAt de role, desde que o
	// gravado ainda tenha UpdatedAt igual a expectedUpdatedAt. Devolve
	// ErrRoleNotFound, ErrRoleNameTaken ou, se outra gravação o alterou,
	// ErrRoleConflict.
	Update(ctx context.Context, role domain.Role, expectedUpdatedAt time.Time) error
}

// RoleIDGenerator gera IDs novos de papel.
type RoleIDGenerator interface {
	NewRoleID() (domain.RoleID, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
