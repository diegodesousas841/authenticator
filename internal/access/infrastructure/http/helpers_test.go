package http_test

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	accesshttp "github.com/diegodesousas841/authenticator/internal/access/infrastructure/http"
)

const (
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	// accessPath é Prefix com o tenant preenchido.
	accessPath = "/admin/tenants/" + tenantID + "/access"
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

// command é um caso de uso sem saída, feito de uma função.
type command[I any] func(context.Context, I) error

func (f command[I]) Execute(ctx context.Context, in I) error { return f(ctx, in) }

// unexpectedCommand falha o teste se o handler chamar o caso de uso.
func unexpectedCommand[I any](t *testing.T) command[I] {
	return func(context.Context, I) error {
		t.Helper()
		t.Error("caso de uso chamado sem ser esperado")
		return nil
	}
}

// serve monta as rotas em Prefix, como o cmd/api faz: é o ponto de montagem que
// traz o {tenantID}.
func serve(uc accesshttp.UseCases, method, target, body string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(accesshttp.Prefix, accesshttp.Routes(accesshttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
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
