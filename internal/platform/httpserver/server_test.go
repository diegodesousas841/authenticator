package httpserver_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/httpserver"
)

// waitTimeout limita as esperas dos testes, para que um defeito no shutdown
// falhe o teste em vez de travá-lo.
const waitTimeout = 5 * time.Second

func TestServeStopsCleanlyWithoutRequests(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	done, _ := start(ctx, t, httpserver.New(httpserver.Config{}, http.NotFoundHandler()))

	cancel()

	if err := wait(t, done); err != nil {
		t.Errorf("Serve = %v, quer nil", err)
	}
}

func TestServeFinishesInFlightRequestOnShutdown(t *testing.T) {
	t.Parallel()

	started, release := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		if r.Context().Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done, addr := start(ctx, t, httpserver.New(httpserver.Config{}, handler))
	response := get(addr)
	<-started

	cancel()
	waitUntilRefused(t, addr)
	close(release)

	if res := <-response; res.err != nil || res.status != http.StatusOK {
		t.Errorf("requisição em andamento = %d, %v; quer 200", res.status, res.err)
	}
	if err := wait(t, done); err != nil {
		t.Errorf("Serve = %v, quer nil", err)
	}
}

func TestServeForcesCloseWhenShutdownTimesOut(t *testing.T) {
	t.Parallel()

	started, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	})

	ctx, cancel := context.WithCancel(context.Background())
	cfg := httpserver.Config{ShutdownTimeout: 50 * time.Millisecond}
	done, addr := start(ctx, t, httpserver.New(cfg, handler))
	response := get(addr)
	<-started

	cancel()

	if err := wait(t, done); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Serve = %v, quer context.DeadlineExceeded", err)
	}
	if res := <-response; res.err == nil {
		t.Errorf("requisição presa deveria ser cortada, veio %d", res.status)
	}
}

func TestRunFailsWhenAddressIsInUse(t *testing.T) {
	t.Parallel()

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })

	srv := httpserver.New(httpserver.Config{Addr: busy.Addr().String()}, http.NotFoundHandler())

	if err := srv.Run(context.Background()); err == nil {
		t.Error("Run num endereço ocupado deveria falhar")
	}
}

func start(ctx context.Context, t *testing.T, srv *httpserver.Server) (done <-chan error, addr string) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ctx, ln) }()
	return errc, ln.Addr().String()
}

func wait(t *testing.T, done <-chan error) error {
	t.Helper()

	select {
	case err := <-done:
		return err
	case <-time.After(waitTimeout):
		t.Fatal("Serve não retornou depois do shutdown")
		return nil
	}
}

type result struct {
	status int
	err    error
}

func get(addr string) <-chan result {
	out := make(chan result, 1)
	go func() {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+addr, http.NoBody)
		if err != nil {
			out <- result{err: err}
			return
		}
		res, err := client.Do(req)
		if err != nil {
			out <- result{err: err}
			return
		}
		_ = res.Body.Close()
		out <- result{status: res.StatusCode}
	}()
	return out
}

// waitUntilRefused espera o shutdown fechar o listener: depois disso, conexões
// novas são recusadas enquanto as em andamento seguem.
func waitUntilRefused(t *testing.T, addr string) {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("o servidor continuou aceitando conexões depois do shutdown")
}
