// Package migrate aplica migrações SQL versionadas com o goose (veja
// docs/adr/0003-migracoes.md). Não conhece nenhum contexto: recebe o pool e o
// FS com os arquivos NNNNN_descricao.sql.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// DefaultShutdownTimeout é o prazo para a migração em andamento terminar
// depois do sinal de parada.
const DefaultShutdownTimeout = 10 * time.Second

// ErrNothingToRollback indica que Down não tem migração aplicada para desfazer.
var ErrNothingToRollback = errors.New("nenhuma migração aplicada para desfazer")

// Config configura o Migrator. Campos zerados usam os padrões.
type Config struct {
	ShutdownTimeout time.Duration
}

// Status é o estado de uma migração do FS no banco.
type Status struct {
	Version int64
	Name    string
	Applied bool
}

// Migrator aplica e desfaz as migrações de um FS. Um advisory lock do Postgres
// impede que duas réplicas subindo juntas migrem ao mesmo tempo.
type Migrator struct {
	// provider é nil quando o FS não tem migrações: tudo vira "nada a fazer".
	provider        *goose.Provider
	shutdownTimeout time.Duration
}

// New prepara o Migrator. O *sql.DB que o goose exige sai do próprio pool;
// Close o libera sem fechar o pool.
func New(pool *pgxpool.Pool, fsys fs.FS, cfg Config) (*Migrator, error) {
	shutdownTimeout := cfg.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = DefaultShutdownTimeout
	}

	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, fmt.Errorf("criando o lock das migrações: %w", err)
	}
	db := stdlib.OpenDBFromPool(pool)
	provider, err := goose.NewProvider(goose.DialectPostgres, db, fsys,
		goose.WithDisableGlobalRegistry(true),
		goose.WithSessionLocker(locker),
	)
	if errors.Is(err, goose.ErrNoMigrations) {
		return &Migrator{shutdownTimeout: shutdownTimeout}, db.Close()
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("carregando as migrações: %w", err), db.Close())
	}
	return &Migrator{provider: provider, shutdownTimeout: shutdownTimeout}, nil
}

// Up aplica as migrações pendentes, uma por vez, e devolve as versões
// aplicadas. Quando ctx é cancelado, a migração em andamento ainda tem o prazo
// de shutdown para terminar, e as seguintes não começam. Se o prazo estoura, a
// migração é cancelada (a transação faz rollback) e o erro embrulha
// context.DeadlineExceeded.
func (m *Migrator) Up(ctx context.Context) ([]int64, error) {
	if m.provider == nil {
		return nil, nil
	}

	var applied []int64
	for ctx.Err() == nil {
		version, err := m.upByOne(ctx)
		if errors.Is(err, goose.ErrNoNextVersion) {
			break
		}
		if err != nil {
			return applied, err
		}
		applied = append(applied, version)
	}
	return applied, nil
}

func (m *Migrator) upByOne(ctx context.Context) (int64, error) {
	runCtx, cancel := m.withShutdownGrace(ctx)
	defer cancel()

	result, err := m.provider.UpByOne(runCtx)
	if err != nil {
		return 0, m.wrap(runCtx, "aplicando migração", err)
	}
	return result.Source.Version, nil
}

// Down desfaz a última migração aplicada e devolve a versão dela, com o mesmo
// prazo de shutdown de Up.
func (m *Migrator) Down(ctx context.Context) (int64, error) {
	if m.provider == nil {
		return 0, ErrNothingToRollback
	}

	runCtx, cancel := m.withShutdownGrace(ctx)
	defer cancel()

	result, err := m.provider.Down(runCtx)
	if errors.Is(err, goose.ErrNoNextVersion) {
		return 0, ErrNothingToRollback
	}
	if err != nil {
		return 0, m.wrap(runCtx, "desfazendo migração", err)
	}
	return result.Source.Version, nil
}

// Status lista as migrações do FS em ordem de versão, com o estado no banco.
func (m *Migrator) Status(ctx context.Context) ([]Status, error) {
	if m.provider == nil {
		return nil, nil
	}

	all, err := m.provider.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("lendo o estado das migrações: %w", err)
	}
	status := make([]Status, 0, len(all))
	for _, s := range all {
		status = append(status, Status{
			Version: s.Source.Version,
			Name:    path.Base(s.Source.Path),
			Applied: s.State == goose.StateApplied,
		})
	}
	return status, nil
}

// Close libera o *sql.DB do goose. O pool continua aberto.
func (m *Migrator) Close() error {
	if m.provider == nil {
		return nil
	}
	if err := m.provider.Close(); err != nil {
		return fmt.Errorf("fechando as migrações: %w", err)
	}
	return nil
}

// withShutdownGrace devolve um contexto que não morre junto com ctx: ele só é
// cancelado shutdownTimeout depois de ctx, com context.DeadlineExceeded como
// causa.
func (m *Migrator) withShutdownGrace(ctx context.Context) (context.Context, context.CancelFunc) {
	runCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(m.shutdownTimeout)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel(context.DeadlineExceeded)
		case <-runCtx.Done():
		}
	})
	return runCtx, func() {
		stop()
		cancel(context.Canceled)
	}
}

func (m *Migrator) wrap(runCtx context.Context, action string, err error) error {
	if cause := context.Cause(runCtx); errors.Is(cause, context.DeadlineExceeded) {
		return fmt.Errorf("%s: prazo de shutdown de %s estourou: %w: %w", action, m.shutdownTimeout, cause, err)
	}
	return fmt.Errorf("%s: %w", action, err)
}
