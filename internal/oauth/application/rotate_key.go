package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// RotateKeyInput pede a próxima chave de assinatura de um tenant.
type RotateKeyInput struct {
	TenantID string
}

// RotateKey cria a próxima chave de assinatura de um tenant. A primeira chave
// assina desde já; as seguintes esperam o prazo de ativação da política.
type RotateKey struct {
	keys      KeyStore
	ids       KeyIDGenerator
	generator KeyGenerator
	sealer    KeySealer
	clock     Clock
	policy    domain.RotationPolicy
}

// NewRotateKey monta o caso de uso.
func NewRotateKey(keys KeyStore, ids KeyIDGenerator, generator KeyGenerator, sealer KeySealer, clock Clock, policy domain.RotationPolicy) *RotateKey {
	return &RotateKey{keys: keys, ids: ids, generator: generator, sealer: sealer, clock: clock, policy: policy}
}

// Execute gera, cifra e grava a chave nova. Devolve ErrTenantNotFound,
// domain.ErrKeyRotationPending ou ErrKeyRotationConflict, embrulhados.
func (uc *RotateKey) Execute(ctx context.Context, in RotateKeyInput) (KeyOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return KeyOutput{}, fmt.Errorf("rotacionando chave: %w: %w", ErrTenantNotFound, err)
	}
	existing, err := uc.keys.Keys(ctx, tenantID)
	if err != nil {
		return KeyOutput{}, fmt.Errorf("lendo as chaves do tenant %s: %w", tenantID, err)
	}
	ring := domain.NewKeyRing(existing)

	id, err := uc.ids.NewKeyID()
	if err != nil {
		return KeyOutput{}, fmt.Errorf("gerando ID de chave no tenant %s: %w", tenantID, err)
	}
	material, err := uc.material(tenantID, id)
	if err != nil {
		return KeyOutput{}, err
	}
	now := uc.clock.Now()
	key, err := ring.Rotate(id, tenantID, material, now, uc.policy)
	if err != nil {
		return KeyOutput{}, fmt.Errorf("rotacionando chave do tenant %s: %w", tenantID, err)
	}
	if err := uc.keys.Create(ctx, key, latestID(ring)); err != nil {
		return KeyOutput{}, fmt.Errorf("gravando chave %s do tenant %s: %w", id, tenantID, err)
	}

	rotated := domain.NewKeyRing(append(ring.Keys(), key)).Describe(now, uc.policy)
	return toKeyOutput(rotated[len(rotated)-1]), nil
}

// material gera o par da chave id e cifra a parte privada.
func (uc *RotateKey) material(tenantID domain.TenantID, id domain.KeyID) (domain.KeyMaterial, error) {
	public, private, err := uc.generator.Generate(id, domain.AlgorithmRS256)
	if err != nil {
		return domain.KeyMaterial{}, fmt.Errorf("gerando o par da chave %s do tenant %s: %w", id, tenantID, err)
	}
	sealed, err := uc.sealer.Seal(tenantID, id, private)
	if err != nil {
		return domain.KeyMaterial{}, fmt.Errorf("cifrando a chave %s do tenant %s: %w", id, tenantID, err)
	}
	return domain.KeyMaterial{Algorithm: domain.AlgorithmRS256, Public: public, Private: sealed}, nil
}

// latestID é a chave que a rotação substitui: a última a ativar, ou o ID zero
// se o tenant ainda não tem chaves.
func latestID(ring domain.KeyRing) domain.KeyID {
	keys := ring.Keys()
	if len(keys) == 0 {
		return domain.KeyID{}
	}
	return keys[len(keys)-1].ID
}
