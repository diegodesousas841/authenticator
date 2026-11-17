// Package admin compõe o contexto de access para o cmd/admin: só os casos de
// uso, sem rotas HTTP (veja ADR 0004 e ADR 0011).
package admin

import (
	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/idgen"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/subjects"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
)

// Subjects são os casos de uso de outros contextos que conferem quem recebe um
// papel. O cmd/admin os obtém do bootstrap de cada contexto.
type Subjects struct {
	Users   subjects.UserFinder
	Clients subjects.ClientFinder
}

// APICreator devolve o caso de uso que cria APIs.
func APICreator(d app.Deps) *application.CreateAPI {
	return application.NewCreateAPI(accesspg.NewAPIs(d.DB), idgen.IDs{}, clock.System{})
}

// RoleCreator devolve o caso de uso que cria papéis.
func RoleCreator(d app.Deps) *application.CreateRole {
	return application.NewCreateRole(accesspg.NewRoles(d.DB), accesspg.NewAPIs(d.DB), idgen.IDs{}, clock.System{})
}

// RoleAssigner devolve o caso de uso que atribui papéis.
func RoleAssigner(d app.Deps, s Subjects) *application.AssignRole {
	return application.NewAssignRole(accesspg.NewAssignments(d.DB), subjects.NewChecker(s.Users, s.Clients), clock.System{})
}

// PermissionChecker devolve o caso de uso que confere permissões, para o
// contexto client validar os scopes.
func PermissionChecker(d app.Deps) *application.CheckPermissions {
	return application.NewCheckPermissions(accesspg.NewAPIs(d.DB))
}
