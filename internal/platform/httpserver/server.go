package httpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

const (
	// DefaultShutdownTimeout é o prazo para as requisições em andamento
	// terminarem depois do sinal de parada.
	DefaultShutdownTimeout = 10 * time.Second

	readHeaderTimeout = 5 * time.Second
	readTimeout       = 15 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
)

// Config configura o servidor. Campos zerados usam os padrões.
type Config struct {
	Addr            string
	ShutdownTimeout time.Duration
}

// Server é um servidor HTTP com timeouts e graceful shutdown.
type Server struct {
	srv             *http.Server
	shutdownTimeout time.Duration
}

// New cria um servidor que atende handler em cfg.Addr.
func New(cfg Config, handler http.Handler) *Server {
	shutdownTimeout := cfg.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = DefaultShutdownTimeout
	}
	return &Server{
		// BaseContext fica no padrão (context.Background): o contexto das
		// requisições não é cancelado pelo sinal de parada, só pelo prazo
		// do shutdown.
		srv: &http.Server{
			Addr:              cfg.Addr,
			Handler:           handler,
			ReadHeaderTimeout: readHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       idleTimeout,
		},
		shutdownTimeout: shutdownTimeout,
	}
}

// Run escuta em cfg.Addr e atende até ctx ser cancelado. Veja Serve.
func (s *Server) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.srv.Addr)
	if err != nil {
		return fmt.Errorf("escutando em %s: %w", s.srv.Addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve atende em ln até ctx ser cancelado e então faz o graceful shutdown:
// recusa conexões novas, fecha as ociosas e espera as requisições em
// andamento até o prazo. Devolve nil num shutdown limpo e um erro que embrulha
// context.DeadlineExceeded quando o prazo estoura e as conexões são cortadas.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.srv.Serve(ln) }()

	select {
	case err := <-serveErr:
		return fmt.Errorf("servidor HTTP parou: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.shutdownTimeout)
	defer cancel()
	if err := s.srv.Shutdown(shutdownCtx); err != nil {
		return errors.Join(fmt.Errorf("shutdown do servidor HTTP: %w", err), s.srv.Close())
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("servidor HTTP parou: %w", err)
	}
	return nil
}
