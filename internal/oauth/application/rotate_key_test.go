package application_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

type rotateFixture struct {
	keys      *fakeKeys
	ids       *fakeKeyIDs
	generator *fakeGenerator
	sealer    fakeSealer
	uc        *application.RotateKey
}

func newRotateFixture(t *testing.T, keys *fakeKeys) *rotateFixture {
	t.Helper()
	f := &rotateFixture{keys: keys, ids: &fakeKeyIDs{ids: []string{keyTwo}}, generator: &fakeGenerator{}}
	f.build(t)
	return f
}

func (f *rotateFixture) build(t *testing.T) {
	t.Helper()
	f.uc = application.NewRotateKey(f.keys, f.ids, f.generator, f.sealer, &fakeClock{now: fixedTime}, mustPolicy(t))
}

func TestRotateKeyCreatesTheFirstKeyActive(t *testing.T) {
	t.Parallel()

	f := newRotateFixture(t, newFakeKeys())
	out, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: tenantA})
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}

	want := application.KeyOutput{ID: keyTwo, Algorithm: "RS256", State: "active", CreatedAt: fixedTime, ActivatesAt: fixedTime}
	if out != want {
		t.Errorf("Execute = %+v, quer %+v", out, want)
	}
	if f.generator.alg != domain.AlgorithmRS256 {
		t.Errorf("gerou a chave com %q, quer RS256", f.generator.alg)
	}
	if len(f.keys.replaces) != 1 || f.keys.replaces[0] != (domain.KeyID{}) {
		t.Errorf("a primeira chave sucedeu %v, quer nenhuma", f.keys.replaces)
	}
}

func TestRotateKeySealsThePrivateKeyBoundToTheTenantAndKey(t *testing.T) {
	t.Parallel()

	f := newRotateFixture(t, newFakeKeys())
	if _, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: tenantA}); err != nil {
		t.Fatalf("Execute = %v", err)
	}

	key := f.keys.created[0]
	if want := tenantA + "|" + keyTwo + "|privada-" + keyTwo; string(key.PrivateKey.Ciphertext()) != want {
		t.Errorf("gravou a chave privada %q, quer %q", key.PrivateKey.Ciphertext(), want)
	}
	if want := `{"kid":"` + keyTwo + `"}`; string(key.PublicKey.JWK()) != want {
		t.Errorf("gravou a chave pública %s, quer %s", key.PublicKey.JWK(), want)
	}
}

func TestRotateKeyReplacesTheLatestKeyAfterTheActivationDelay(t *testing.T) {
	t.Parallel()

	f := newRotateFixture(t, newFakeKeys(storedKey(t, keyOne, fixedTime.Add(-30*24*time.Hour))))
	out, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: tenantA})
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}

	if out.State != "pending" || !out.ActivatesAt.Equal(fixedTime.Add(activationDelay)) {
		t.Errorf("Execute = %+v, quer pendente até %s", out, fixedTime.Add(activationDelay))
	}
	if f.keys.replaces[0].String() != keyOne {
		t.Errorf("a chave nova sucedeu %q, quer %s", f.keys.replaces[0], keyOne)
	}
}

func TestRotateKeyFailsWhileAKeyIsPending(t *testing.T) {
	t.Parallel()

	f := newRotateFixture(t, newFakeKeys(storedKey(t, keyOne, fixedTime.Add(time.Hour))))
	_, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: tenantA})
	if !errors.Is(err, domain.ErrKeyRotationPending) {
		t.Errorf("Execute = %v, quer ErrKeyRotationPending", err)
	}
	if len(f.keys.created) != 0 {
		t.Error("gravou uma chave com outra pendente")
	}
}

func TestRotateKeyTranslatesMalformedTenantIDToNotFound(t *testing.T) {
	t.Parallel()

	f := newRotateFixture(t, newFakeKeys())
	_, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: "acme"})
	if !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Execute = %v, quer ErrTenantNotFound", err)
	}
}

func TestRotateKeyPropagatesStoreErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		tenant string
		keys   *fakeKeys
		want   error
	}{
		{"tenant inexistente", unknownTenant, newFakeKeys(), application.ErrTenantNotFound},
		{"rotação concorrente", tenantA, &fakeKeys{replaced: map[string]bool{"": true}}, application.ErrKeyRotationConflict},
		{"falha na leitura", tenantA, &fakeKeys{readErr: errBoom}, errBoom},
		{"falha na gravação", tenantA, &fakeKeys{createErr: errBoom}, errBoom},
	}
	for _, tt := range tests {
		f := newRotateFixture(t, tt.keys)
		if _, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: tt.tenant}); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}

func TestRotateKeyPropagatesKeyMaterialErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(f *rotateFixture)
	}{
		{"falha no ID", func(f *rotateFixture) { f.ids.err = errBoom }},
		{"falha na geração", func(f *rotateFixture) { f.generator.err = errBoom }},
		{"falha na cifra", func(f *rotateFixture) { f.sealer.err = errBoom }},
	}
	for _, tt := range tests {
		f := newRotateFixture(t, newFakeKeys())
		tt.setup(f)
		f.build(t)
		if _, err := f.uc.Execute(context.Background(), application.RotateKeyInput{TenantID: tenantA}); !errors.Is(err, errBoom) {
			t.Errorf("%s: Execute = %v, quer errBoom", tt.name, err)
		}
		if len(f.keys.created) != 0 {
			t.Errorf("%s: gravou uma chave", tt.name)
		}
	}
}

func TestPrivateKeyIsRedactedWhenFormatted(t *testing.T) {
	t.Parallel()

	key := application.NewPrivateKey([]byte("segredo"))
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, key); strings.Contains(out, "segredo") {
			t.Errorf("Sprintf(%s) = %q, expõe a chave privada", verb, out)
		}
	}
}
