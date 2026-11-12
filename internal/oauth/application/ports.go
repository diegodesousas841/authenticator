// Package application guarda os casos de uso de oauth e as portas de que
// precisam para persistir as chaves de assinatura, gerá-las, cifrá-las, gerar
// IDs e ler o relógio. As portas são implementadas na infraestrutura.
package application

import (
	"context"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// ErrTenantNotFound indica um tenant que não existe.
	ErrTenantNotFound domain.Error = "tenant_not_found"
	// ErrKeyRotationConflict indica uma rotação que outra, do mesmo tenant,
	// gravou entre a leitura das chaves e a gravação da nova.
	ErrKeyRotationConflict domain.Error = "key_rotation_conflict"
)

// KeySource lê as chaves de assinatura de um tenant.
type KeySource interface {
	// Keys devolve todas as chaves do tenant, em qualquer ordem, inclusive as
	// que já saíram do JWKS.
	Keys(ctx context.Context, tenantID domain.TenantID) ([]domain.SigningKey, error)
}

// KeyCreator grava chaves novas.
type KeyCreator interface {
	// Create grava key como sucessora de replaces, a chave mais recente que a
	// rotação leu, ou o ID zero na primeira chave do tenant. Cada chave tem
	// uma só sucessora: devolve ErrKeyRotationConflict se outra já sucedeu
	// replaces, e ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, key domain.SigningKey, replaces domain.KeyID) error
}

// KeyStore lê e grava as chaves de um tenant.
type KeyStore interface {
	KeySource
	KeyCreator
}

// KeyIDGenerator gera IDs novos de chave.
type KeyIDGenerator interface {
	NewKeyID() (domain.KeyID, error)
}

// KeyGenerator gera pares de chaves de assinatura.
type KeyGenerator interface {
	// Generate gera um par para alg. A parte pública volta como JWK com kid
	// id; a privada volta em claro, e só existe até ser cifrada.
	Generate(id domain.KeyID, alg domain.Algorithm) (domain.PublicKey, PrivateKey, error)
}

// KeySealer cifra chaves privadas com a chave mestra.
type KeySealer interface {
	// Seal cifra private presa ao tenant e à chave id: o texto cifrado não
	// abre como a chave de outro tenant nem de outra chave.
	Seal(tenantID domain.TenantID, id domain.KeyID, private PrivateKey) (domain.SealedPrivateKey, error)
}

// Tenant é o tenant que o slug da URL identifica.
type Tenant struct {
	ID   domain.TenantID
	Slug string
}

// TenantResolver traduz o slug do issuer (/t/<slug>) no tenant, para os
// endpoints públicos.
type TenantResolver interface {
	// Resolve devolve o tenant ativo do slug. Devolve ErrTenantNotFound se ele
	// não existe ou está desativado: um tenant desativado não é issuer.
	Resolve(ctx context.Context, slug string) (Tenant, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
