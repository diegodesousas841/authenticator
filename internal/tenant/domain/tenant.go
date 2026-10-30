package domain

import "time"

// Status é o estado do ciclo de vida de um tenant.
type Status string

const (
	// StatusActive é o tenant que autentica e emite tokens.
	StatusActive Status = "active"
	// StatusDisabled é o tenant fora de serviço: os dados ficam, mas ele não
	// autentica nem emite tokens.
	StatusDisabled Status = "disabled"
)

// Tenant é uma organização isolada, com os próprios usuários, clients e
// chaves. A v1 não apaga tenants, só os desativa.
type Tenant struct {
	ID        ID
	Slug      Slug
	Name      Name
	Status    Status
	CreatedAt time.Time
	UpdatedAt time.Time
}

// NewTenant cria um tenant ativo em now.
func NewTenant(id ID, slug Slug, name Name, now time.Time) Tenant {
	return Tenant{ID: id, Slug: slug, Name: name, Status: StatusActive, CreatedAt: now, UpdatedAt: now}
}

// IsActive diz se o tenant pode autenticar e emitir tokens.
func (t *Tenant) IsActive() bool {
	return t.Status == StatusActive
}

// Rename troca o nome de exibição. O slug não muda.
func (t *Tenant) Rename(name Name, now time.Time) {
	t.Name = name
	t.UpdatedAt = now
}

// Disable suspende o tenant. Num tenant já desativado, não muda nada.
func (t *Tenant) Disable(now time.Time) {
	t.changeStatus(StatusDisabled, now)
}

// Enable reativa o tenant. Num tenant já ativo, não muda nada.
func (t *Tenant) Enable(now time.Time) {
	t.changeStatus(StatusActive, now)
}

func (t *Tenant) changeStatus(status Status, now time.Time) {
	if t.Status == status {
		return
	}
	t.Status = status
	t.UpdatedAt = now
}
