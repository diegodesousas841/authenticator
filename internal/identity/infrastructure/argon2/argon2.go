// Package argon2 implementa as portas PasswordHasher e PasswordVerifier de
// identity com argon2id, no formato PHC:
//
//	$argon2id$v=19$m=<KiB>,t=<iterações>,p=<paralelismo>$<salt>$<chave>
//
// Os parâmetros ficam em cada hash, então subir os do Hasher não invalida as
// senhas gravadas antes.
package argon2

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	xargon2 "golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

const (
	// Mínimos do OWASP Password Storage Cheat Sheet para argon2id.
	minMemoryKiB   = 19 * 1024
	minIterations  = 2
	minParallelism = 1

	// maxMemoryKiB é o teto aceito ao ler um hash gravado, para que um hash
	// corrompido não peça memória sem limite.
	maxMemoryKiB = 1024 * 1024

	// Tamanhos recomendados pelo RFC 9106.
	saltLength = 16
	keyLength  = 32

	algorithm = "argon2id"
)

var (
	// ErrWeakParams indica parâmetros abaixo do mínimo do OWASP.
	ErrWeakParams = errors.New("parâmetros do argon2id abaixo do mínimo do OWASP (m=19456 KiB, t=2, p=1)")
	// ErrInvalidConcurrency indica um limite de hashes simultâneos menor que um.
	ErrInvalidConcurrency = errors.New("o limite de hashes simultâneos precisa ser ao menos 1")
	// ErrMalformedHash indica um hash fora do formato PHC do argon2id. A
	// mensagem nunca repete o hash.
	ErrMalformedHash = errors.New("hash de senha fora do formato argon2id")
)

// Params são os parâmetros de custo do argon2id.
type Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

// DefaultParams são os mínimos do OWASP: o padrão e também o piso.
var DefaultParams = Params{MemoryKiB: minMemoryKiB, Iterations: minIterations, Parallelism: minParallelism}

// Hasher calcula e confere hashes de senha. Cada cálculo aloca MemoryKiB, então
// no máximo maxConcurrent rodam ao mesmo tempo: o pico de memória fica em
// maxConcurrent × MemoryKiB, e uma rajada de logins espera na fila.
type Hasher struct {
	params Params
	slots  chan struct{}
}

// NewHasher monta o Hasher. Devolve ErrWeakParams para parâmetros abaixo do
// mínimo, para que um erro de configuração não enfraqueça as senhas em
// silêncio, e ErrInvalidConcurrency para maxConcurrent menor que um.
func NewHasher(params Params, maxConcurrent int) (*Hasher, error) {
	if params.MemoryKiB < minMemoryKiB || params.Iterations < minIterations || params.Parallelism < minParallelism {
		return nil, fmt.Errorf("%w: m=%d, t=%d, p=%d", ErrWeakParams, params.MemoryKiB, params.Iterations, params.Parallelism)
	}
	if maxConcurrent < 1 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidConcurrency, maxConcurrent)
	}
	return newHasher(params, maxConcurrent), nil
}

func newHasher(params Params, maxConcurrent int) *Hasher {
	return &Hasher{params: params, slots: make(chan struct{}, maxConcurrent)}
}

// Hash calcula o hash de password com um salt novo. Espera por vaga e devolve
// o erro de ctx se ele acabar antes.
func (h *Hasher) Hash(ctx context.Context, password domain.Password) (domain.PasswordHash, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return domain.PasswordHash{}, fmt.Errorf("gerando o salt: %w", err)
	}
	key, err := h.derive(ctx, password, salt, h.params, keyLength)
	if err != nil {
		return domain.PasswordHash{}, err
	}
	return domain.ParsePasswordHash(encode(h.params, salt, key))
}

// Verify diz se password confere com hash, usando os parâmetros gravados no
// hash. Senha errada é false, sem erro. Devolve ErrMalformedHash para um hash
// fora do formato e o erro de ctx se ele acabar na espera por vaga.
func (h *Hasher) Verify(ctx context.Context, hash domain.PasswordHash, password domain.Password) (bool, error) {
	params, salt, key, err := decode(hash.Encoded())
	if err != nil {
		return false, err
	}
	got, err := h.derive(ctx, password, salt, params, uint32(len(key))) //nolint:gosec // decode limita a chave ao tamanho de um hash gravado
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, key) == 1, nil
}

// derive espera por vaga e calcula a chave.
func (h *Hasher) derive(ctx context.Context, password domain.Password, salt []byte, params Params, length uint32) ([]byte, error) {
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("esperando vaga para o hash da senha: %w", ctx.Err())
	}
	defer func() { <-h.slots }()

	// O NIST recomenda normalizar a senha: o mesmo "é" pode chegar composto
	// ou decomposto, conforme o teclado e o sistema.
	plaintext := norm.NFKC.String(password.Plaintext())
	return xargon2.IDKey([]byte(plaintext), salt, params.Iterations, params.MemoryKiB, params.Parallelism, length), nil
}

func encode(params Params, salt, key []byte) string {
	return fmt.Sprintf("$%s$v=%d$%s$%s$%s",
		algorithm, xargon2.Version, encodeParams(params),
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

func encodeParams(params Params) string {
	return fmt.Sprintf("m=%d,t=%d,p=%d", params.MemoryKiB, params.Iterations, params.Parallelism)
}

// decode lê o formato de encode. Cada campo é relido e comparado com o
// original, para recusar sobras como "m=64,t=1,p=1,x=2".
func decode(encoded string) (Params, []byte, []byte, error) {
	fields := strings.Split(encoded, "$")
	if len(fields) != 6 || fields[0] != "" || fields[1] != algorithm || fields[2] != fmt.Sprintf("v=%d", xargon2.Version) {
		return Params{}, nil, nil, ErrMalformedHash
	}

	var params Params
	_, err := fmt.Sscanf(fields[3], "m=%d,t=%d,p=%d", &params.MemoryKiB, &params.Iterations, &params.Parallelism)
	if err != nil || encodeParams(params) != fields[3] ||
		params.MemoryKiB == 0 || params.MemoryKiB > maxMemoryKiB || params.Iterations == 0 || params.Parallelism == 0 {
		return Params{}, nil, nil, ErrMalformedHash
	}

	salt, saltErr := base64.RawStdEncoding.DecodeString(fields[4])
	key, keyErr := base64.RawStdEncoding.DecodeString(fields[5])
	if saltErr != nil || keyErr != nil || len(salt) == 0 || len(key) == 0 || len(key) > keyLength {
		return Params{}, nil, nil, ErrMalformedHash
	}
	return params, salt, key, nil
}
