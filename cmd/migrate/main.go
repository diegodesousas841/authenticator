// Command migrate é o entrypoint das migrações SQL de migrations/: aplica,
// desfaz, mostra o estado e cria novas migrações.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres"
	"github.com/diegodesousas841/go-scaffold-ai-ready/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/go-scaffold-ai-ready/migrations"
)

// serviceName identifica o processo nos logs. O `make rename` o substitui.
const serviceName = "go-scaffold-ai-ready"

// migrationsDir é onde o create escreve, relativo à raiz do repositório, de
// onde o make roda. As demais operações usam as migrações embutidas no binário.
const migrationsDir = "migrations"

const usage = "uso: migrate up | down | status | create <nome>"

type config struct {
	DatabaseURL     string
	ShutdownTimeout time.Duration
}

type command struct {
	name string
	arg  string
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("servico", serviceName, "entrypoint", "migrate")
	if err := run(logger, os.Stdout, os.Getenv, os.Args[1:]); err != nil {
		logger.Error("encerrando com erro", "erro", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger, out io.Writer, getenv func(string) string, args []string) error {
	cmd, err := parseCommand(args)
	if err != nil {
		return err
	}
	if cmd.name == "create" {
		file, err := migrate.Create(migrationsDir, cmd.arg)
		if err != nil {
			return err
		}
		logger.Info("migração criada", "arquivo", file)
		return nil
	}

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
			logger.Info("sinal recebido, terminando a migração em andamento", "sinal", sig.String(), "prazo", cfg.ShutdownTimeout.String())
			cancel()
		case <-ctx.Done():
		}
	}()

	pool, err := postgres.Open(ctx, postgres.Config{URL: cfg.DatabaseURL})
	if err != nil {
		return err
	}
	defer pool.Close()

	m, err := migrate.New(pool, migrations.FS, migrate.Config{ShutdownTimeout: cfg.ShutdownTimeout})
	if err != nil {
		return err
	}
	return errors.Join(execute(ctx, logger, out, m, cmd), m.Close())
}

func execute(ctx context.Context, logger *slog.Logger, out io.Writer, m *migrate.Migrator, cmd command) error {
	switch cmd.name {
	case "up":
		applied, err := m.Up(ctx)
		for _, version := range applied {
			logger.Info("migração aplicada", "versao", version)
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			logger.Info("interrompido antes das próximas migrações")
		}
		logger.Info("migrações em dia", "aplicadas", len(applied))
		return nil
	case "down":
		version, err := m.Down(ctx)
		if err != nil {
			return err
		}
		logger.Info("migração desfeita", "versao", version)
		return nil
	default:
		return printStatus(ctx, out, m)
	}
}

func printStatus(ctx context.Context, out io.Writer, m *migrate.Migrator) error {
	status, err := m.Status(ctx)
	if err != nil {
		return err
	}
	if len(status) == 0 {
		_, err := fmt.Fprintf(out, "nenhuma migração em %s/\n", migrationsDir)
		return err
	}

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "VERSÃO\tESTADO\tARQUIVO")
	for _, s := range status {
		state := "pendente"
		if s.Applied {
			state = "aplicada"
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\n", s.Version, state, s.Name)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("escrevendo o estado: %w", err)
	}
	return nil
}

func parseCommand(args []string) (command, error) {
	switch {
	case len(args) == 1 && (args[0] == "up" || args[0] == "down" || args[0] == "status"):
		return command{name: args[0]}, nil
	case len(args) == 2 && args[0] == "create":
		return command{name: "create", arg: args[1]}, nil
	default:
		return command{}, errors.New(usage)
	}
}

func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{DatabaseURL: getenv("DATABASE_URL"), ShutdownTimeout: migrate.DefaultShutdownTimeout}
	if cfg.DatabaseURL == "" {
		return config{}, errors.New("DATABASE_URL é obrigatório")
	}
	if raw := getenv("MIGRATE_SHUTDOWN_TIMEOUT"); raw != "" {
		timeout, err := time.ParseDuration(raw)
		if err != nil {
			return config{}, fmt.Errorf("MIGRATE_SHUTDOWN_TIMEOUT inválido: %w", err)
		}
		if timeout <= 0 {
			return config{}, errors.New("MIGRATE_SHUTDOWN_TIMEOUT precisa ser positivo")
		}
		cfg.ShutdownTimeout = timeout
	}
	return cfg, nil
}
