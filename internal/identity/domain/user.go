package domain

import "time"

// User é uma pessoa que entra num tenant com e-mail e senha.
type User struct {
	ID           UserID
	TenantID     TenantID
	Email        Email
	Name         Name
	PasswordHash PasswordHash
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// NewUser cria um usuário em now. O hash chega pronto: calculá-lo é trabalho
// da aplicação, pela porta PasswordHasher.
func NewUser(id UserID, tenantID TenantID, email Email, name Name, hash PasswordHash, now time.Time) User {
	return User{
		ID: id, TenantID: tenantID, Email: email, Name: name, PasswordHash: hash,
		CreatedAt: now, UpdatedAt: now,
	}
}
