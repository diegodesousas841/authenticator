package http_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const (
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	// keysPath é AdminPrefix com o tenant preenchido.
	keysPath = "/admin/tenants/" + tenantID + "/keys"
)

// useCase é um caso de uso feito de uma função.
type useCase[I, O any] func(context.Context, I) (O, error)

func (f useCase[I, O]) Execute(ctx context.Context, in I) (O, error) { return f(ctx, in) }

// unexpected falha o teste se o handler chamar o caso de uso.
func unexpected[I, O any](t *testing.T) useCase[I, O] {
	return func(context.Context, I) (O, error) {
		t.Helper()
		t.Error("caso de uso chamado sem ser esperado")
		var zero O
		return zero, nil
	}
}

// serveAdmin monta as rotas de administração em AdminPrefix, como o cmd/api
// faz: é o ponto de montagem que traz o {tenantID}.
func serveAdmin(uc oauthhttp.UseCases, method, target string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(oauthhttp.AdminPrefix, oauthhttp.AdminRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

// serveIssuer monta as rotas públicas em IssuerPrefix, como o cmd/api faz: é o
// ponto de montagem que traz o {slug}.
func serveIssuer(uc oauthhttp.UseCases, target string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(oauthhttp.IssuerPrefix, oauthhttp.IssuerRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func assertResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, body string) {
	t.Helper()

	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, quer application/json", got)
	}
	if rec.Code != status || strings.TrimSpace(rec.Body.String()) != body {
		t.Errorf("resposta = %d %s\nquer %d %s", rec.Code, rec.Body, status, body)
	}
}
