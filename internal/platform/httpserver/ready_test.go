package httpserver_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/httpserver"
)

// pingFunc é um httpserver.Pinger feito de uma função, para cada teste
// decidir a resposta da dependência.
type pingFunc func(context.Context) error

func (f pingFunc) Ping(ctx context.Context) error { return f(ctx) }

func TestReadyRespondsOKWhenDependencyAnswers(t *testing.T) {
	t.Parallel()

	rec := serveReady(context.Background(), t, pingFunc(func(context.Context) error { return nil }))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, quer 200", rec.Code)
	}
}

func TestReadyRespondsUnavailableWhenDependencyFails(t *testing.T) {
	t.Parallel()

	rec := serveReady(context.Background(), t, pingFunc(func(context.Context) error { return errors.New("conexão recusada") }))

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, quer 503", rec.Code)
	}
}

func TestReadyGivesUpWhenDependencyHangs(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	hanging := pingFunc(func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})

	rec := serveReady(ctx, t, hanging)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, quer 503", rec.Code)
	}
}

func serveReady(ctx context.Context, t *testing.T, p httpserver.Pinger) *httptest.ResponseRecorder {
	t.Helper()

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/readyz", http.NoBody)
	httpserver.Ready(p).ServeHTTP(rec, req)
	return rec
}
