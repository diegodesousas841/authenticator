package application_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
)

func TestListKeysDescribesEachKeyInActivationOrder(t *testing.T) {
	t.Parallel()

	second := storedKey(t, keyTwo, fixedTime.Add(-time.Minute))
	first := storedKey(t, keyOne, fixedTime.Add(-30*24*time.Hour))
	uc := application.NewListKeys(newFakeKeys(second, first), &fakeClock{now: fixedTime}, mustPolicy(t))

	out, err := uc.Execute(context.Background(), application.ListKeysInput{TenantID: tenantA})
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	want := []application.KeyOutput{
		{ID: keyOne, Algorithm: "RS256", State: "retired", CreatedAt: first.CreatedAt, ActivatesAt: first.ActivatesAt},
		{ID: keyTwo, Algorithm: "RS256", State: "active", CreatedAt: second.CreatedAt, ActivatesAt: second.ActivatesAt},
	}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("Execute = %+v, quer %+v", out, want)
	}
}

func TestListKeysOfATenantWithoutKeysIsEmpty(t *testing.T) {
	t.Parallel()

	uc := application.NewListKeys(newFakeKeys(), &fakeClock{now: fixedTime}, mustPolicy(t))
	out, err := uc.Execute(context.Background(), application.ListKeysInput{TenantID: tenantA})
	if err != nil || len(out) != 0 {
		t.Errorf("Execute = %+v, %v, quer lista vazia", out, err)
	}
}

func TestListKeysTranslatesMalformedTenantIDToNotFound(t *testing.T) {
	t.Parallel()

	uc := application.NewListKeys(newFakeKeys(), &fakeClock{now: fixedTime}, mustPolicy(t))
	if _, err := uc.Execute(context.Background(), application.ListKeysInput{TenantID: "acme"}); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Execute = %v, quer ErrTenantNotFound", err)
	}
}

func TestListKeysPropagatesReadErrors(t *testing.T) {
	t.Parallel()

	uc := application.NewListKeys(&fakeKeys{readErr: errBoom}, &fakeClock{now: fixedTime}, mustPolicy(t))
	if _, err := uc.Execute(context.Background(), application.ListKeysInput{TenantID: tenantA}); !errors.Is(err, errBoom) {
		t.Errorf("Execute = %v, quer errBoom", err)
	}
}
