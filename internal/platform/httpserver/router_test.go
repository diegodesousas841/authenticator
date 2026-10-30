package httpserver_test

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/httpserver"
)

func TestRouterReadsPathParameter(t *testing.T) {
	t.Parallel()

	r := httpserver.NewRouter()
	r.Get("/pedidos/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pedido", r.PathValue("id"))
	})

	rec := serve(r, http.MethodGet, "/pedidos/42", nil)

	if got := rec.Header().Get("X-Pedido"); rec.Code != http.StatusOK || got != "42" {
		t.Errorf("GET /pedidos/42 = %d, id %q; quer 200 e id \"42\"", rec.Code, got)
	}
}

func TestRouterExposesRequestID(t *testing.T) {
	t.Parallel()

	r := httpserver.NewRouter()
	r.Get("/", func(http.ResponseWriter, *http.Request) {})

	if got := serve(r, http.MethodGet, "/", nil).Header().Get(httpserver.RequestIDHeader); got == "" {
		t.Errorf("header %s vazio, quer um ID gerado", httpserver.RequestIDHeader)
	}

	incoming := http.Header{httpserver.RequestIDHeader: {"abc-123"}}
	if got := serve(r, http.MethodGet, "/", incoming).Header().Get(httpserver.RequestIDHeader); got != "abc-123" {
		t.Errorf("header %s = %q, quer o ID recebido \"abc-123\"", httpserver.RequestIDHeader, got)
	}
}

func TestRouterAppliesGlobalAndRouteMiddlewares(t *testing.T) {
	t.Parallel()

	r := httpserver.NewRouter()
	r.Use(tag("X-Global"))
	r.Get("/livre", func(http.ResponseWriter, *http.Request) {})
	r.With(tag("X-Rota")).Get("/protegida", func(http.ResponseWriter, *http.Request) {})

	livre := serve(r, http.MethodGet, "/livre", nil).Header()
	protegida := serve(r, http.MethodGet, "/protegida", nil).Header()

	if livre.Get("X-Global") == "" || protegida.Get("X-Global") == "" {
		t.Error("middleware global deveria valer para todas as rotas")
	}
	if livre.Get("X-Rota") != "" {
		t.Error("middleware de rota vazou para /livre")
	}
	if protegida.Get("X-Rota") == "" {
		t.Error("middleware de rota não rodou em /protegida")
	}
}

func TestRouterRecoversFromPanic(t *testing.T) {
	t.Parallel()

	r := httpserver.NewRouter()
	r.Get("/", func(http.ResponseWriter, *http.Request) { panic("falha inesperada") })

	if rec := serve(r, http.MethodGet, "/", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, quer 500", rec.Code)
	}
}

func serve(r chi.Router, method, target string, header http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, http.NoBody)
	maps.Copy(req.Header, header)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func tag(header string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(header, "1")
			next.ServeHTTP(w, r)
		})
	}
}
