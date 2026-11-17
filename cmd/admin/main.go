// Command admin é o entrypoint da administração do processo: o bootstrap do
// tenant de sistema e do primeiro administrador, que roda uma única vez depois
// do cmd/migrate (veja ADR 0011).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	accessadmin "github.com/diegodesousas841/authenticator/internal/access/bootstrap/admin"
	clientadmin "github.com/diegodesousas841/authenticator/internal/client/bootstrap/admin"
	identityadmin "github.com/diegodesousas841/authenticator/internal/identity/bootstrap/admin"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
	oauthapp "github.com/diegodesousas841/authenticator/internal/oauth/application"
	oauthadmin "github.com/diegodesousas841/authenticator/internal/oauth/bootstrap/admin"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/system/application"
	systemadmin "github.com/diegodesousas841/authenticator/internal/system/bootstrap/admin"
	tenantadmin "github.com/diegodesousas841/authenticator/internal/tenant/bootstrap/admin"
)

// serviceName identifica o processo nos logs. O `make rename` o substitui.
const serviceName = "authenticator"

const usage = "uso: admin bootstrap -email <e-mail> -name <nome>, com a senha em ADMIN_PASSWORD"

// errUsage indica uma chamada fora do uso.
var errUsage = errors.New(usage)

type config struct {
	DatabaseURL string
	// Slug e Audience são o tenant de sistema e a API admin, os mesmos do
	// cmd/api.
	Slug     string
	Audience string
	Password string
	Identity argon2.Config
	OAuth    oauthadmin.Config
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("servico", serviceName, "entrypoint", "admin")

	// O bootstrap leva segundos e, interrompido, deixaria o tenant pela
	// metade: o primeiro sinal só avisa, e o segundo, com o comportamento
	// padrão, mata o processo.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-signals
		signal.Stop(signals)
		logger.Info("sinal recebido, terminando o bootstrap em andamento", "sinal", sig.String())
	}()

	if err := run(context.Background(), logger, os.Stdout, os.Getenv, os.Args[1:]); err != nil {
		logger.Error("encerrando com erro", "erro", err)
		os.Exit(1)
	}
}

// run faz o bootstrap e escreve em out os IDs e o segredo do client de
// automação, que não aparece em nenhum outro lugar.
func run(ctx context.Context, logger *slog.Logger, out io.Writer, getenv func(string) string, args []string) error {
	in, err := parseBootstrap(args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	in.Slug, in.Audience, in.Password, in.Permission = cfg.Slug, cfg.Audience, cfg.Password, oauthapp.AdminPermission

	pool, err := postgres.Open(ctx, postgres.Config{URL: cfg.DatabaseURL})
	if err != nil {
		return err
	}
	defer pool.Close()
	bootstrap, err := bootstrapper(app.Deps{Logger: logger, DB: pool}, cfg)
	if err != nil {
		return err
	}
	result, err := bootstrap.Execute(ctx, in)
	if err != nil {
		return err
	}
	logger.Info("tenant de sistema criado", "slug", cfg.Slug, "tenant_id", result.TenantID)
	_, err = fmt.Fprintf(out, "tenant_id=%s\nuser_id=%s\nclient_id=%s\nclient_secret=%s\n",
		result.TenantID, result.UserID, result.ClientID, result.ClientSecret)
	return err
}

// bootstrapper monta o bootstrap sobre o bootstrap de cada contexto.
func bootstrapper(deps app.Deps, cfg config) (*application.BootstrapSystem, error) {
	users, err := identityadmin.UserRegistrar(deps, cfg.Identity)
	if err != nil {
		return nil, err
	}
	keys, err := oauthadmin.KeyRotator(deps, cfg.OAuth)
	if err != nil {
		return nil, err
	}
	return systemadmin.Bootstrapper(systemadmin.Contexts{
		Tenants: tenantadmin.TenantCreator(deps),
		Users:   users,
		Keys:    keys,
		APIs:    accessadmin.APICreator(deps),
		Roles:   accessadmin.RoleCreator(deps),
		Assignments: accessadmin.RoleAssigner(deps, accessadmin.Subjects{
			Users: identityadmin.UserFinder(deps), Clients: clientadmin.ClientFinder(deps),
		}),
		Clients: clientadmin.ClientCreator(deps, accessadmin.PermissionChecker(deps)),
	}), nil
}

// parseBootstrap lê a ação e os flags. Devolve errUsage fora do uso.
func parseBootstrap(args []string) (application.BootstrapInput, error) {
	if len(args) == 0 || args[0] != "bootstrap" {
		return application.BootstrapInput{}, errUsage
	}
	flags := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	email := flags.String("email", "", "e-mail do primeiro administrador")
	name := flags.String("name", "", "nome do primeiro administrador")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 || *email == "" || *name == "" {
		return application.BootstrapInput{}, errUsage
	}
	return application.BootstrapInput{Email: *email, Name: *name}, nil
}

// loadConfig lê DATABASE_URL e ADMIN_PASSWORD, obrigatórias, ADMIN_TENANT_SLUG
// e ADMIN_AUDIENCE, com os padrões do cmd/api, e as do hasher e da chave
// mestra, as mesmas do cmd/api. A senha vem do ambiente para não ficar no
// histórico do shell.
func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{
		DatabaseURL: getenv("DATABASE_URL"), Password: getenv("ADMIN_PASSWORD"),
		Slug: oauthapp.DefaultAdminTenantSlug, Audience: oauthapp.DefaultAdminAudience,
	}
	if cfg.DatabaseURL == "" {
		return config{}, errors.New("DATABASE_URL é obrigatório")
	}
	if cfg.Password == "" {
		return config{}, errors.New("ADMIN_PASSWORD é obrigatório")
	}
	if slug := getenv("ADMIN_TENANT_SLUG"); slug != "" {
		cfg.Slug = slug
	}
	if audience := getenv("ADMIN_AUDIENCE"); audience != "" {
		cfg.Audience = audience
	}
	var err error
	if cfg.Identity, err = identityadmin.LoadConfig(getenv); err != nil {
		return config{}, err
	}
	if cfg.OAuth, err = oauthadmin.LoadConfig(getenv); err != nil {
		return config{}, err
	}
	return cfg, nil
}
