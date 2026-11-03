package argon2_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
	"github.com/diegodesousas841/authenticator/internal/identity/infrastructure/argon2"
)

const secret = "correct horse battery staple"

// lightParams deixam os testes rápidos. Só os testes de configuração usam os
// parâmetros reais.
var lightParams = argon2.Params{MemoryKiB: 64, Iterations: 1, Parallelism: 1}

func TestHashThenVerify(t *testing.T) {
	t.Parallel()

	hasher := argon2.NewUncheckedHasher(lightParams, 1)
	hash := mustHash(t, hasher, secret)

	tests := map[string]bool{secret: true, secret + "!": false}
	for plaintext, want := range tests {
		if got, err := hasher.Verify(t.Context(), hash, mustPassword(t, plaintext)); err != nil || got != want {
			t.Errorf("Verify(%q) = %v, %v; quer %v", plaintext, got, err, want)
		}
	}
}

func TestHashUsesFreshSalt(t *testing.T) {
	t.Parallel()

	hasher := argon2.NewUncheckedHasher(lightParams, 1)
	if first, second := mustHash(t, hasher, secret), mustHash(t, hasher, secret); first.Encoded() == second.Encoded() {
		t.Errorf("dois hashes da mesma senha saíram iguais: %s", first.Encoded())
	}
}

// Os parâmetros ficam no hash: subir os parâmetros do hasher não invalida as
// senhas gravadas antes.
func TestVerifyUsesParamsStoredInHash(t *testing.T) {
	t.Parallel()

	old := mustHash(t, argon2.NewUncheckedHasher(lightParams, 1), secret)
	stronger := argon2.NewUncheckedHasher(argon2.Params{MemoryKiB: 128, Iterations: 2, Parallelism: 2}, 1)

	if ok, err := stronger.Verify(t.Context(), old, mustPassword(t, secret)); err != nil || !ok {
		t.Errorf("Verify com parâmetros novos = %v, %v; quer true", ok, err)
	}
}

// A mesma senha digitada com "é" composto (U+00E9) ou decomposto (e + U+0301)
// tem de conferir, como recomenda o NIST.
func TestVerifyNormalizesUnicode(t *testing.T) {
	t.Parallel()

	hasher := argon2.NewUncheckedHasher(lightParams, 1)
	hash := mustHash(t, hasher, "minha senha é longa")

	if ok, err := hasher.Verify(t.Context(), hash, mustPassword(t, "minha senha é longa")); err != nil || !ok {
		t.Errorf("Verify com é decomposto = %v, %v; quer true", ok, err)
	}
}

func TestVerifyRejectsMalformedHash(t *testing.T) {
	t.Parallel()

	malformed := []string{
		"hash",
		"$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=16$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=0,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=64,t=0,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=64,t=1,p=0$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=64,t=1,p=1,x=2$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=64,t=1,p=1$!!!$aGFzaGhhc2g",
		"$argon2id$v=19$m=64,t=1,p=1$$aGFzaGhhc2g",
		"$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$",
		"$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ",
	}
	hasher := argon2.NewUncheckedHasher(lightParams, 1)
	for _, encoded := range malformed {
		hash, err := domain.ParsePasswordHash(encoded)
		if err != nil {
			t.Fatalf("ParsePasswordHash(%q): %v", encoded, err)
		}
		if ok, err := hasher.Verify(t.Context(), hash, mustPassword(t, secret)); ok || !errors.Is(err, argon2.ErrMalformedHash) {
			t.Errorf("Verify(%q) = %v, %v; quer ErrMalformedHash", encoded, ok, err)
		}
	}
}

func TestNewHasherUsesOWASPParams(t *testing.T) {
	t.Parallel()

	hasher, err := argon2.NewHasher(argon2.DefaultParams, 1)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	hash := mustHash(t, hasher, secret)
	if !strings.HasPrefix(hash.Encoded(), "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("hash = %s, quer os parâmetros do OWASP", hash.Encoded())
	}
	if ok, err := hasher.Verify(t.Context(), hash, mustPassword(t, secret)); err != nil || !ok {
		t.Errorf("Verify = %v, %v; quer true", ok, err)
	}
}

func TestNewHasherRejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	weaker := func(change func(*argon2.Params)) argon2.Params {
		params := argon2.DefaultParams
		change(&params)
		return params
	}
	tests := map[string]struct {
		params        argon2.Params
		maxConcurrent int
		want          error
	}{
		"memória":      {weaker(func(p *argon2.Params) { p.MemoryKiB-- }), 1, argon2.ErrWeakParams},
		"iterações":    {weaker(func(p *argon2.Params) { p.Iterations-- }), 1, argon2.ErrWeakParams},
		"paralelismo":  {weaker(func(p *argon2.Params) { p.Parallelism = 0 }), 1, argon2.ErrWeakParams},
		"concorrência": {argon2.DefaultParams, 0, argon2.ErrInvalidConcurrency},
	}
	for name, tt := range tests {
		if _, err := argon2.NewHasher(tt.params, tt.maxConcurrent); !errors.Is(err, tt.want) {
			t.Errorf("%s: NewHasher = %v, quer %v", name, err, tt.want)
		}
	}
}

// Com todas as vagas ocupadas, Hash e Verify esperam e desistem quando o ctx
// acaba: uma rajada de logins vira fila, não falta de memória.
func TestHashAndVerifyWaitForFreeSlot(t *testing.T) {
	t.Parallel()

	hasher := argon2.NewUncheckedHasher(lightParams, 1)
	hash := mustHash(t, hasher, secret)
	release := hasher.HoldSlot()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := hasher.Hash(ctx, mustPassword(t, secret)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Hash sem vaga = %v, quer DeadlineExceeded", err)
	}
	if _, err := hasher.Verify(ctx, hash, mustPassword(t, secret)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Verify sem vaga = %v, quer DeadlineExceeded", err)
	}

	release()
	if ok, err := hasher.Verify(t.Context(), hash, mustPassword(t, secret)); err != nil || !ok {
		t.Errorf("Verify depois de liberar a vaga = %v, %v; quer true", ok, err)
	}
}

func mustHash(t *testing.T, hasher *argon2.Hasher, plaintext string) domain.PasswordHash {
	t.Helper()

	hash, err := hasher.Hash(t.Context(), mustPassword(t, plaintext))
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	return hash
}

func mustPassword(t *testing.T, plaintext string) domain.Password {
	t.Helper()

	password, err := domain.NewPassword(plaintext)
	if err != nil {
		t.Fatalf("NewPassword(%q): %v", plaintext, err)
	}
	return password
}
