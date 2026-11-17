package oauth_test

import (
	"context"
	"errors"
	"testing"

	oauthapp "github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/oauth"
)

type rotateKey func(context.Context, oauthapp.RotateKeyInput) (oauthapp.KeyOutput, error)

func (f rotateKey) Execute(ctx context.Context, in oauthapp.RotateKeyInput) (oauthapp.KeyOutput, error) {
	return f(ctx, in)
}

func TestCreateFirstRotatesTheTenantKey(t *testing.T) {
	t.Parallel()

	var got oauthapp.RotateKeyInput
	keys := oauth.NewKeys(rotateKey(func(_ context.Context, in oauthapp.RotateKeyInput) (oauthapp.KeyOutput, error) {
		got = in
		return oauthapp.KeyOutput{}, nil
	}))
	if err := keys.CreateFirst(t.Context(), "t-1"); err != nil || got.TenantID != "t-1" {
		t.Errorf("CreateFirst = %v; pedido %+v", err, got)
	}

	boom := errors.New("falha simulada")
	failing := oauth.NewKeys(rotateKey(func(context.Context, oauthapp.RotateKeyInput) (oauthapp.KeyOutput, error) {
		return oauthapp.KeyOutput{}, boom
	}))
	if err := failing.CreateFirst(t.Context(), "t-1"); !errors.Is(err, boom) {
		t.Errorf("CreateFirst = %v, quer a falha", err)
	}
}
