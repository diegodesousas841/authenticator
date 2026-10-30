package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/pressly/goose/v3"
)

// validName aceita nomes que viram parte do arquivo sem escapar do diretório.
var validName = regexp.MustCompile(`^[a-z0-9_]+$`)

const template = `-- +goose Up
-- Escreva aqui o SQL que aplica a mudança.


-- +goose Down
-- Escreva aqui o SQL que desfaz exatamente o Up.

`

// Create escreve em dir a próxima migração, NNNNN_<name>.sql, com as seções
// Up e Down vazias, e devolve o caminho dela. A numeração é sequencial, e não
// por timestamp, para que duas branches com a mesma versão colidam no review
// em vez de rodarem fora de ordem.
func Create(dir, name string) (string, error) {
	if !validName.MatchString(name) {
		return "", fmt.Errorf("nome de migração %q inválido: use letras minúsculas, dígitos e _", name)
	}

	next, err := nextVersion(dir)
	if err != nil {
		return "", err
	}
	file := filepath.Join(dir, fmt.Sprintf("%05d_%s.sql", next, name))
	//nolint:gosec // migração é código-fonte versionado: precisa ser legível por outros, como os demais arquivos do repositório
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", fmt.Errorf("criando migração: %w", err)
	}
	if _, err := f.WriteString(template); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("escrevendo migração: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("escrevendo migração: %w", err)
	}
	return file, nil
}

func nextVersion(dir string) (int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("lendo o diretório de migrações: %w", err)
	}
	var highest int64
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		// Arquivos sem prefixo numérico são ignorados, como o goose faz.
		if version, err := goose.NumericComponent(entry.Name()); err == nil && version > highest {
			highest = version
		}
	}
	return highest + 1, nil
}
