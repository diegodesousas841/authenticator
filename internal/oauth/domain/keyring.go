package domain

import (
	"fmt"
	"slices"
	"time"
)

// MaxSignedTokenLifetime é a vida mais longa de um token assinado, a do access
// token da ADR 0007. Uma chave substituída fica publicada pelo menos esse
// tempo, para que todo token assinado com ela ainda possa ser validado.
const MaxSignedTokenLifetime = 10 * time.Minute

// ErrKeyRotationPending indica uma rotação pedida enquanto a chave da rotação
// anterior ainda espera para assinar.
const ErrKeyRotationPending Error = "key_rotation_pending"

// RotationPolicy são os prazos da rotação de chaves.
type RotationPolicy struct {
	activationDelay time.Duration
	retentionPeriod time.Duration
}

// NewRotationPolicy valida os prazos. activationDelay é quanto uma chave nova
// fica só publicada antes de assinar, para que quem valida tokens a encontre
// no JWKS que guardou em cache. retentionPeriod é quanto uma chave substituída
// continua publicada, e não pode ser menor que MaxSignedTokenLifetime.
func NewRotationPolicy(activationDelay, retentionPeriod time.Duration) (RotationPolicy, error) {
	if activationDelay <= 0 {
		return RotationPolicy{}, fmt.Errorf("prazo de ativação de chave precisa ser positivo: %s", activationDelay)
	}
	if retentionPeriod < MaxSignedTokenLifetime {
		return RotationPolicy{}, fmt.Errorf("retenção de chave de %s é menor que a vida de um token, %s", retentionPeriod, MaxSignedTokenLifetime)
	}
	return RotationPolicy{activationDelay: activationDelay, retentionPeriod: retentionPeriod}, nil
}

// KeyState é a situação de uma chave num instante.
type KeyState string

const (
	// KeyStatePending é a chave publicada que ainda não assina.
	KeyStatePending KeyState = "pending"
	// KeyStateActive é a chave que assina.
	KeyStateActive KeyState = "active"
	// KeyStateRetired é a chave substituída que continua publicada, para
	// validar os tokens que ela assinou.
	KeyStateRetired KeyState = "retired"
	// KeyStateExpired é a chave que saiu do JWKS.
	KeyStateExpired KeyState = "expired"
)

// KeyView é uma chave e a sua situação num instante.
type KeyView struct {
	Key   SigningKey
	State KeyState
}

// KeyRing são as chaves de um tenant, em ordem de ativação. A situação de cada
// uma decorre só dos instantes gravados nela e na seguinte: a rotação não
// altera chaves já gravadas.
type KeyRing struct {
	keys []SigningKey
}

// NewKeyRing ordena as chaves do tenant pela ativação.
func NewKeyRing(keys []SigningKey) KeyRing {
	sorted := slices.Clone(keys)
	slices.SortStableFunc(sorted, func(a, b SigningKey) int {
		return a.ActivatesAt.Compare(b.ActivatesAt)
	})
	return KeyRing{keys: sorted}
}

// Keys devolve as chaves em ordem de ativação.
func (r KeyRing) Keys() []SigningKey {
	return slices.Clone(r.keys)
}

// Describe devolve cada chave com a sua situação em now. Uma chave deixa de
// assinar quando a seguinte se torna ativa, e sai do JWKS retentionPeriod
// depois disso.
func (r KeyRing) Describe(now time.Time, policy RotationPolicy) []KeyView {
	views := make([]KeyView, 0, len(r.keys))
	for i, key := range r.keys {
		views = append(views, KeyView{Key: key, State: r.stateAt(i, now, policy)})
	}
	return views
}

func (r KeyRing) stateAt(i int, now time.Time, policy RotationPolicy) KeyState {
	key := r.keys[i]
	if now.Before(key.ActivatesAt) {
		return KeyStatePending
	}
	if i == len(r.keys)-1 || now.Before(r.keys[i+1].ActivatesAt) {
		return KeyStateActive
	}
	if now.Before(r.keys[i+1].ActivatesAt.Add(policy.retentionPeriod)) {
		return KeyStateRetired
	}
	return KeyStateExpired
}

// Active devolve a chave que assina em now, se houver.
func (r KeyRing) Active(now time.Time) (SigningKey, bool) {
	for _, key := range slices.Backward(r.keys) {
		if !now.Before(key.ActivatesAt) {
			return key, true
		}
	}
	return SigningKey{}, false
}

// Published devolve as chaves que entram no JWKS em now: as pendentes, a ativa
// e as substituídas ainda na retenção.
func (r KeyRing) Published(now time.Time, policy RotationPolicy) []SigningKey {
	var published []SigningKey
	for _, view := range r.Describe(now, policy) {
		if view.State != KeyStateExpired {
			published = append(published, view.Key)
		}
	}
	return published
}

// Rotate cria a próxima chave do tenant com material. A primeira chave assina
// desde já, porque não há token anterior a validar. As seguintes esperam o
// prazo de ativação da política. Devolve ErrKeyRotationPending se a chave da
// rotação anterior ainda não assina.
func (r KeyRing) Rotate(id KeyID, tenantID TenantID, material KeyMaterial, now time.Time, policy RotationPolicy) (SigningKey, error) {
	if slices.ContainsFunc(r.keys, func(k SigningKey) bool { return now.Before(k.ActivatesAt) }) {
		return SigningKey{}, ErrKeyRotationPending
	}
	activatesAt := now
	if _, ok := r.Active(now); ok {
		activatesAt = now.Add(policy.activationDelay)
	}
	return SigningKey{
		ID:          id,
		TenantID:    tenantID,
		Algorithm:   material.Algorithm,
		PublicKey:   material.Public,
		PrivateKey:  material.Private,
		CreatedAt:   now,
		ActivatesAt: activatesAt,
	}, nil
}
