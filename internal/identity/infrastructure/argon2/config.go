package argon2

import (
	"fmt"
	"math"
	"runtime"
	"strconv"
)

// Config são as opções do hasher de senhas, a mesma em todo entrypoint.
type Config struct {
	// Hashing são os parâmetros do argon2id. Abaixo dos mínimos do OWASP, o
	// NewHasher recusa a configuração.
	Hashing Params
	// MaxConcurrentHashes limita os hashes simultâneos e, assim, o pico de
	// memória: MaxConcurrentHashes × Hashing.MemoryKiB.
	MaxConcurrentHashes int
}

// LoadConfig lê a configuração das variáveis de ambiente ARGON2_MEMORY_KIB,
// ARGON2_ITERATIONS, ARGON2_PARALLELISM e ARGON2_MAX_CONCURRENT. As ausentes
// ficam nos mínimos do OWASP e em GOMAXPROCS hashes simultâneos.
func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{Hashing: DefaultParams, MaxConcurrentHashes: runtime.GOMAXPROCS(0)}
	vars := []struct {
		name  string
		parse func(raw string) error
	}{
		{"ARGON2_MEMORY_KIB", func(raw string) (err error) { cfg.Hashing.MemoryKiB, err = parseUint32(raw); return err }},
		{"ARGON2_ITERATIONS", func(raw string) (err error) { cfg.Hashing.Iterations, err = parseUint32(raw); return err }},
		{"ARGON2_PARALLELISM", func(raw string) (err error) { cfg.Hashing.Parallelism, err = parseUint8(raw); return err }},
		{"ARGON2_MAX_CONCURRENT", func(raw string) (err error) { cfg.MaxConcurrentHashes, err = strconv.Atoi(raw); return err }},
	}
	for _, v := range vars {
		if raw := getenv(v.name); raw != "" {
			if err := v.parse(raw); err != nil {
				return Config{}, fmt.Errorf("%s inválido: %w", v.name, err)
			}
		}
	}
	return cfg, nil
}

// parseUint32 e parseUint8 leem inteiros que cabem no tipo de destino. A
// comparação com o máximo repete o que o bitSize do ParseUint já garante, mas
// é ela que mostra ao gosec (G115) que o valor cabe no tipo menor.
func parseUint32(raw string) (uint32, error) {
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || v > math.MaxUint32 {
		return 0, err
	}
	return uint32(v), nil
}

func parseUint8(raw string) (uint8, error) {
	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || v > math.MaxUint8 {
		return 0, err
	}
	return uint8(v), nil
}
