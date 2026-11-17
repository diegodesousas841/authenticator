// Package api compõe o contexto de access para o cmd/api: repositórios no
// Postgres, casos de uso e rotas HTTP de administração de permissões (veja ADR
// 0004 e ADR 0006).
package api

import (
	"github.com/diegodesousas841/authenticator/internal/access/application"
	accesshttp "github.com/diegodesousas841/authenticator/internal/access/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/idgen"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/subjects"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// Subjects são os casos de uso de outros contextos que conferem quem recebe um
// papel. O cmd/api os obtém do bootstrap de cada contexto.
type Subjects struct {
	Users   subjects.UserFinder
	Clients subjects.ClientFinder
}

// Module devolve as rotas de administração de permissões, prontas para o
// cmd/api montar. O cálculo das permissões efetivas não entra aqui: o cmd/api o
// entrega ao /token de oauth com PermissionResolver.
func Module(d app.Deps, s Subjects) httpserver.Module {
	apis := accesspg.NewAPIs(d.DB)
	roles := accesspg.NewRoles(d.DB)
	assignments := accesspg.NewAssignments(d.DB)
	now := clock.System{}
	ids := idgen.IDs{}
	handlers := accesshttp.NewHandlers(d.Logger, accesshttp.UseCases{
		CreateAPI:      application.NewCreateAPI(apis, ids, now),
		GetAPI:         application.NewGetAPI(apis),
		ListAPIs:       application.NewListAPIs(apis),
		AddPermissions: application.NewAddPermissions(apis, now),
		CreateRole:     application.NewCreateRole(roles, apis, ids, now),
		GetRole:        application.NewGetRole(roles),
		ListRoles:      application.NewListRoles(roles),
		UpdateRole:     application.NewUpdateRole(roles, apis, now),
		AssignRole:     application.NewAssignRole(assignments, subjects.NewChecker(s.Users, s.Clients), now),
		UnassignRole:   application.NewUnassignRole(assignments),
		SubjectRoles:   application.NewListSubjectRoles(assignments),
	})
	return httpserver.Module{Prefix: accesshttp.Prefix, Handler: accesshttp.Routes(handlers)}
}

// PermissionChecker devolve o caso de uso que confere permissões, para o
// cmd/api entregar ao contexto client.
func PermissionChecker(d app.Deps) *application.CheckPermissions {
	return application.NewCheckPermissions(accesspg.NewAPIs(d.DB))
}

// PermissionResolver devolve o caso de uso que calcula as permissões efetivas
// de um token, para o cmd/api entregar ao /token do contexto oauth.
func PermissionResolver(d app.Deps) *application.ResolvePermissions {
	return application.NewResolvePermissions(accesspg.NewAPIs(d.DB), accesspg.NewAssignments(d.DB))
}
