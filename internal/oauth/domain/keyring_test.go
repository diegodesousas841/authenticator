package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	activationDelay = 24 * time.Hour
	retentionPeriod = time.Hour
)

var start = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)

func mustPolicy(t *testing.T) domain.RotationPolicy {
	t.Helper()
	policy, err := domain.NewRotationPolicy(activationDelay, retentionPeriod)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func mustMaterial(t *testing.T) domain.KeyMaterial {
	t.Helper()
	public, err := domain.ParsePublicKey([]byte(`{"kty":"RSA"}`))
	if err != nil {
		t.Fatal(err)
	}
	private, err := domain.ParseSealedPrivateKey([]byte("cifrada"))
	if err != nil {
		t.Fatal(err)
	}
	return domain.KeyMaterial{Algorithm: domain.AlgorithmRS256, Public: public, Private: private}
}

func mustKeyID(t *testing.T, raw string) domain.KeyID {
	t.Helper()
	id, err := domain.ParseKeyID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustTenantID(t *testing.T) domain.TenantID {
	t.Helper()
	id, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// rotate gira o chaveiro em now e devolve o chaveiro com a chave nova.
func rotate(t *testing.T, ring domain.KeyRing, id string, now time.Time) (domain.KeyRing, domain.SigningKey) {
	t.Helper()
	key, err := ring.Rotate(mustKeyID(t, id), mustTenantID(t), mustMaterial(t), now, mustPolicy(t))
	if err != nil {
		t.Fatalf("Rotate(%s) = %v", id, err)
	}
	return domain.NewKeyRing(append(ring.Keys(), key)), key
}

func states(ring domain.KeyRing, now time.Time, policy domain.RotationPolicy) map[string]domain.KeyState {
	out := map[string]domain.KeyState{}
	for _, view := range ring.Describe(now, policy) {
		out[view.Key.ID.String()] = view.State
	}
	return out
}

func TestNewRotationPolicyRejectsNonPositiveActivationDelay(t *testing.T) {
	t.Parallel()

	for _, delay := range []time.Duration{0, -time.Minute} {
		if _, err := domain.NewRotationPolicy(delay, retentionPeriod); err == nil {
			t.Errorf("NewRotationPolicy(%s) aceitou um prazo de ativação que não é positivo", delay)
		}
	}
}

func TestNewRotationPolicyRejectsRetentionShorterThanTokenLifetime(t *testing.T) {
	t.Parallel()

	short := domain.MaxSignedTokenLifetime - time.Second
	if _, err := domain.NewRotationPolicy(activationDelay, short); err == nil {
		t.Errorf("NewRotationPolicy aceitou retenção de %s, menor que a vida de um token", short)
	}
	if _, err := domain.NewRotationPolicy(activationDelay, domain.MaxSignedTokenLifetime); err != nil {
		t.Errorf("NewRotationPolicy recusou retenção igual à vida de um token: %v", err)
	}
}

func TestRotateOnEmptyRingSignsImmediately(t *testing.T) {
	t.Parallel()

	_, key := rotate(t, domain.NewKeyRing(nil), keyOne, start)

	if key.TenantID.String() != tenantA || key.Algorithm != domain.AlgorithmRS256 {
		t.Errorf("chave = %+v, quer tenant %s e RS256", key, tenantA)
	}
	if !key.CreatedAt.Equal(start) || !key.ActivatesAt.Equal(start) {
		t.Errorf("criada em %s e ativa em %s, quer as duas em %s", key.CreatedAt, key.ActivatesAt, start)
	}
}

func TestRotateWithActiveKeyWaitsForActivationDelay(t *testing.T) {
	t.Parallel()

	ring, _ := rotate(t, domain.NewKeyRing(nil), keyOne, start)
	now := start.Add(30 * 24 * time.Hour)
	_, key := rotate(t, ring, keyTwo, now)

	if want := now.Add(activationDelay); !key.ActivatesAt.Equal(want) {
		t.Errorf("ActivatesAt = %s, quer %s", key.ActivatesAt, want)
	}
}

func TestRotateWhileAKeyIsPendingFails(t *testing.T) {
	t.Parallel()

	ring, _ := rotate(t, domain.NewKeyRing(nil), keyOne, start)
	ring, _ = rotate(t, ring, keyTwo, start.Add(time.Hour))

	_, err := ring.Rotate(mustKeyID(t, keyThree), mustTenantID(t), mustMaterial(t), start.Add(2*time.Hour), mustPolicy(t))
	if !errors.Is(err, domain.ErrKeyRotationPending) {
		t.Errorf("Rotate = %v, quer ErrKeyRotationPending", err)
	}
}

func TestKeyStatesFollowTheRotation(t *testing.T) {
	t.Parallel()

	policy := mustPolicy(t)
	ring, _ := rotate(t, domain.NewKeyRing(nil), keyOne, start)
	rotatedAt := start.Add(time.Hour)
	ring, second := rotate(t, ring, keyTwo, rotatedAt)

	tests := []struct {
		name string
		now  time.Time
		want map[string]domain.KeyState
	}{
		{"antes da ativação", rotatedAt, map[string]domain.KeyState{keyOne: domain.KeyStateActive, keyTwo: domain.KeyStatePending}},
		{"na ativação", second.ActivatesAt, map[string]domain.KeyState{keyOne: domain.KeyStateRetired, keyTwo: domain.KeyStateActive}},
		{"no fim da retenção", second.ActivatesAt.Add(retentionPeriod), map[string]domain.KeyState{keyOne: domain.KeyStateExpired, keyTwo: domain.KeyStateActive}},
	}
	for _, tt := range tests {
		got := states(ring, tt.now, policy)
		for id, want := range tt.want {
			if got[id] != want {
				t.Errorf("%s: estado de %s = %q, quer %q", tt.name, id, got[id], want)
			}
		}
	}
}

func TestActiveIsTheKeyThatSignsNow(t *testing.T) {
	t.Parallel()

	if _, ok := domain.NewKeyRing(nil).Active(start); ok {
		t.Error("Active num chaveiro vazio devolveu uma chave")
	}

	ring, _ := rotate(t, domain.NewKeyRing(nil), keyOne, start)
	ring, second := rotate(t, ring, keyTwo, start.Add(time.Hour))

	if key, ok := ring.Active(second.ActivatesAt.Add(-time.Second)); !ok || key.ID.String() != keyOne {
		t.Errorf("Active antes da ativação = %s, %v, quer %s", key.ID, ok, keyOne)
	}
	if key, ok := ring.Active(second.ActivatesAt); !ok || key.ID.String() != keyTwo {
		t.Errorf("Active na ativação = %s, %v, quer %s", key.ID, ok, keyTwo)
	}
}

func TestPublishedLeavesOutExpiredKeys(t *testing.T) {
	t.Parallel()

	policy := mustPolicy(t)
	ring, _ := rotate(t, domain.NewKeyRing(nil), keyOne, start)
	ring, second := rotate(t, ring, keyTwo, start.Add(time.Hour))

	ids := func(keys []domain.SigningKey) []string {
		var out []string
		for _, k := range keys {
			out = append(out, k.ID.String())
		}
		return out
	}
	if got := ids(ring.Published(start.Add(time.Hour), policy)); len(got) != 2 {
		t.Errorf("Published com uma chave pendente = %v, quer as duas", got)
	}
	if got := ids(ring.Published(second.ActivatesAt.Add(retentionPeriod), policy)); len(got) != 1 || got[0] != keyTwo {
		t.Errorf("Published depois da retenção = %v, quer só %s", got, keyTwo)
	}
}

func TestNewKeyRingOrdersByActivation(t *testing.T) {
	t.Parallel()

	ring, first := rotate(t, domain.NewKeyRing(nil), keyOne, start)
	_, second := rotate(t, ring, keyTwo, start.Add(time.Hour))

	keys := domain.NewKeyRing([]domain.SigningKey{second, first}).Keys()
	if keys[0].ID != first.ID || keys[1].ID != second.ID {
		t.Errorf("Keys = %s, %s, quer %s, %s", keys[0].ID, keys[1].ID, first.ID, second.ID)
	}
}
