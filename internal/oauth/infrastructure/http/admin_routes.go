// Package http expõe oauth em HTTP: a administração das chaves de assinatura
// de um tenant, numa API JSON, e as rotas públicas do issuer de cada tenant. É
// montado pelo cmd/api. Até a stack 10 do roadmap, a administração não tem
// autenticação: só pode ficar acessível em rede interna.
package http

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// AdminPrefix é onde o cmd/api monta as rotas de AdminRoutes. O {tenantID} vem
// do ponto de montagem, e os handlers o leem com r.PathValue.
const AdminPrefix = "/admin/tenants/{tenantID}/keys"

// AdminRoutes devolve as rotas de administração das chaves, relativas a
// AdminPrefix.
func AdminRoutes(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/", h.RotateKey)
	r.Get("/", h.ListKeys)
	return r
}
