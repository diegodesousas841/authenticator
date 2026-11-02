// Package http expõe a administração de tenants numa API JSON. É montado pelo
// cmd/api em /admin/tenants e, até a stack 10 do roadmap, não tem
// autenticação: só pode ficar acessível em rede interna.
package http

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// Prefix é onde o cmd/api monta as rotas de Routes.
const Prefix = "/admin/tenants"

// Routes devolve as rotas de tenant, relativas a Prefix.
func Routes(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/", h.CreateTenant)
	r.Get("/", h.ListTenants)
	r.Get("/{id}", h.GetTenant)
	r.Patch("/{id}", h.RenameTenant)
	r.Post("/{id}/disable", h.DisableTenant)
	r.Post("/{id}/enable", h.EnableTenant)
	return r
}
