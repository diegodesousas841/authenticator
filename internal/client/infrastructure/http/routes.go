// Package http expõe a administração dos clients OAuth de um tenant numa API
// JSON. É montado pelo cmd/api em Prefix e, até a stack 10 do roadmap, não tem
// autenticação: só pode ficar acessível em rede interna.
package http

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// Prefix é onde o cmd/api monta as rotas de Routes. O {tenantID} vem do ponto
// de montagem, e os handlers o leem com r.PathValue.
const Prefix = "/admin/tenants/{tenantID}/clients"

// Routes devolve as rotas de client, relativas a Prefix.
func Routes(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/", h.CreateClient)
	r.Get("/", h.ListClients)
	r.Get("/{id}", h.GetClient)
	r.Put("/{id}", h.UpdateClient)
	r.Post("/{id}/secret", h.RotateClientSecret)
	return r
}
