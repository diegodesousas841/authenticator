package application

import (
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// KeyOutput é uma chave de assinatura como a administração a vê: sem material
// de chave, só a situação dela no instante da consulta.
type KeyOutput struct {
	ID          string
	Algorithm   string
	State       string
	CreatedAt   time.Time
	ActivatesAt time.Time
}

func toKeyOutput(view domain.KeyView) KeyOutput {
	return KeyOutput{
		ID: view.Key.ID.String(), Algorithm: string(view.Key.Algorithm), State: string(view.State),
		CreatedAt: view.Key.CreatedAt, ActivatesAt: view.Key.ActivatesAt,
	}
}
