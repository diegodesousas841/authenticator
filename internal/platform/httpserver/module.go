package httpserver

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// Module é o que um contexto entrega ao cmd/api: as suas rotas e o prefixo em
// que são montadas. Vem de internal/<contexto>/bootstrap/api (veja ADR 0004).
type Module struct {
	Prefix  string
	Handler http.Handler
}

// Mount monta cada módulo no próprio prefixo.
func Mount(r chi.Router, modules ...Module) {
	for _, m := range modules {
		r.Mount(m.Prefix, m.Handler)
	}
}
