// Package httpserver é a infraestrutura HTTP comum a toda a aplicação: o
// roteador com os middlewares globais e o servidor com graceful shutdown.
package httpserver

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// RequestIDHeader é o header que carrega o ID da requisição, recebido do
// cliente ou gerado pelo servidor, e devolvido na resposta.
const RequestIDHeader = "X-Request-Id"

// NewRouter cria o roteador com os middlewares globais. Rotas e middlewares
// específicos ficam em internal/<contexto>/infrastructure/http (veja ADR 0001).
func NewRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.RequestID, exposeRequestID, middleware.Recoverer)
	return r
}

// exposeRequestID devolve o ID da requisição ao cliente, para correlacionar
// a resposta com os logs.
func exposeRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(RequestIDHeader, middleware.GetReqID(r.Context()))
		next.ServeHTTP(w, r)
	})
}
