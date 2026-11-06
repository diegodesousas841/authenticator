// Package http expõe a administração das permissões de um tenant numa API JSON.
// É montado pelo cmd/api em Prefix e, até a stack 10 do roadmap, não tem
// autenticação: só pode ficar acessível em rede interna.
package http

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// Prefix é onde o cmd/api monta as rotas de Routes. O {tenantID} vem do ponto
// de montagem, e os handlers o leem com r.PathValue.
const Prefix = "/admin/tenants/{tenantID}/access"

// Routes devolve as rotas de access, relativas a Prefix.
func Routes(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/apis", h.CreateAPI)
	r.Get("/apis", h.ListAPIs)
	r.Get("/apis/{id}", h.GetAPI)
	r.Post("/apis/{id}/permissions", h.AddPermissions)
	r.Post("/roles", h.CreateRole)
	r.Get("/roles", h.ListRoles)
	r.Get("/roles/{id}", h.GetRole)
	r.Put("/roles/{id}", h.UpdateRole)
	r.Put("/roles/{id}/subjects/{subjectType}/{subjectID}", h.AssignRole)
	r.Delete("/roles/{id}/subjects/{subjectType}/{subjectID}", h.UnassignRole)
	r.Get("/subjects/{subjectType}/{subjectID}/roles", h.SubjectRoles)
	return r
}
