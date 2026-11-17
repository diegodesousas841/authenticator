// Command api é o entrypoint do servidor HTTP.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	accessapi "github.com/diegodesousas841/authenticator/internal/access/bootstrap/api"
	clientapi "github.com/diegodesousas841/authenticator/internal/client/bootstrap/api"
	identityapi "github.com/diegodesousas841/authenticator/internal/identity/bootstrap/api"
	oauthapi "github.com/diegodesousas841/authenticator/internal/oauth/bootstrap/api"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	tenantapi "github.com/diegodesousas841/authenticator/internal/tenant/bootstrap/api"
)

// serviceName identifica o processo nos logs. O `make rename` o substitui.
const serviceName = "authenticator"

const defaultAddr = ":8080"

type config struct {
	Addr            string
	ShutdownTimeout time.Duration
	DatabaseURL     string
	Identity        identityapi.Config
	OAuth           oauthapi.Config
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("servico", serviceName, "entrypoint", "api")
	if err := run(logger, os.Getenv); err != nil {
		logger.Error("encerrando com erro", "erro", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger, getenv func(string) string) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}

	// Depois do primeiro sinal, signal.Stop devolve o comportamento padrão:
	// um segundo Ctrl+C mata o processo sem esperar o shutdown.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case sig := <-signals:
			signal.Stop(signals)
			logger.Info("sinal recebido, iniciando shutdown", "sinal", sig.String(), "prazo", cfg.ShutdownTimeout.String())
			cancel()
		case <-ctx.Done():
		}
	}()

	// O defer fecha o pool só depois do shutdown do servidor, quando as
	// requisições em andamento já terminaram de usar o banco.
	pool, err := postgres.Open(ctx, postgres.Config{URL: cfg.DatabaseURL})
	if err != nil {
		return err
	}
	defer pool.Close()

	mods, err := modules(ctx, app.Deps{Logger: logger, DB: pool}, cfg)
	if err != nil {
		return err
	}
	router := newRouter(pool, mods...)
	srv := httpserver.New(httpserver.Config{Addr: cfg.Addr, ShutdownTimeout: cfg.ShutdownTimeout}, router)
	logger.Info("servidor HTTP iniciando", "addr", cfg.Addr)
	if err := srv.Run(ctx); err != nil {
		return err
	}
	logger.Info("shutdown concluído")
	return nil
}

func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{Addr: defaultAddr, ShutdownTimeout: httpserver.DefaultShutdownTimeout, DatabaseURL: getenv("DATABASE_URL")}
	if cfg.DatabaseURL == "" {
		return config{}, errors.New("DATABASE_URL é obrigatório")
	}
	if addr := getenv("HTTP_ADDR"); addr != "" {
		cfg.Addr = addr
	}
	if raw := getenv("HTTP_SHUTDOWN_TIMEOUT"); raw != "" {
		timeout, err := time.ParseDuration(raw)
		if err != nil {
			return config{}, fmt.Errorf("HTTP_SHUTDOWN_TIMEOUT inválido: %w", err)
		}
		if timeout <= 0 {
			return config{}, errors.New("HTTP_SHUTDOWN_TIMEOUT precisa ser positivo")
		}
		cfg.ShutdownTimeout = timeout
	}
	identity, err := identityapi.LoadConfig(getenv)
	if err != nil {
		return config{}, err
	}
	cfg.Identity = identity
	if cfg.OAuth, err = oauthapi.LoadConfig(getenv); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// modules monta um módulo por contexto servido pelo cmd/api, cada um pelo seu
// bootstrap. Um contexto novo é um import e uma linha aqui.
func modules(ctx context.Context, deps app.Deps, cfg config) ([]httpserver.Module, error) {
	identity, err := identityapi.New(deps, cfg.Identity)
	if err != nil {
		return nil, err
	}
	users, err := identity.UserAuthenticator(ctx)
	if err != nil {
		return nil, err
	}
	mods := []httpserver.Module{
		tenantapi.Module(deps),
		identity.Module(),
		clientapi.Module(deps, accessapi.PermissionChecker(deps)),
		accessapi.Module(deps, accessapi.Subjects{Users: identityapi.UserFinder(deps), Clients: clientapi.ClientFinder(deps)}),
	}
	mods = append(mods, oauthapi.Modules(deps, cfg.OAuth, oauthapi.Contexts{
		Tenants:      tenantapi.SlugResolver(deps),
		Clients:      clientapi.ClientAuthenticator(deps),
		Permissions:  accessapi.PermissionResolver(deps),
		ClientLookup: clientapi.ClientFinder(deps),
		Users:        users,
		Profiles:     identityapi.UserFinder(deps),
	})...)
	return guardAdmin(oauthapi.AdminGuard(deps, cfg.OAuth, tenantapi.SlugResolver(deps)), mods), nil
}

// adminPrefix é onde ficam as rotas de administração de todos os contextos.
const adminPrefix = "/admin/"

// guardAdmin põe guard na frente de todo módulo montado abaixo de adminPrefix:
// a administração só responde a quem tem o token da API admin (veja ADR 0011).
func guardAdmin(guard func(http.Handler) http.Handler, mods []httpserver.Module) []httpserver.Module {
	guarded := make([]httpserver.Module, 0, len(mods))
	for _, m := range mods {
		if strings.HasPrefix(m.Prefix+"/", adminPrefix) {
			m.Handler = guard(m.Handler)
		}
		guarded = append(guarded, m)
	}
	return guarded
}

// newRouter monta as rotas do entrypoint. Cada contexto entra como um módulo,
// vindo de internal/<contexto>/bootstrap/api: newRouter(pool,
// <contexto>api.Module(deps)), com deps := app.Deps{...} (veja ADR 0004). db é
// o pool do banco, verificado pelo /readyz.
func newRouter(db httpserver.Pinger, modules ...httpserver.Module) http.Handler {
	r := httpserver.NewRouter()
	r.Get("/healthz", httpserver.Health)
	r.Get("/readyz", httpserver.Ready(db))
	httpserver.Mount(r, modules...)
	return r
}
