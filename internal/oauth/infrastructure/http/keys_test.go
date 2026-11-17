package http_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

const (
	keyID   = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	keyJSON = `{"id":"` + keyID + `","algorithm":"RS256","state":"pending",` +
		`"created_at":"2026-11-11T12:00:00Z","activates_at":"2026-11-12T12:00:00Z"}`
)

var (
	createdAt = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	key       = application.KeyOutput{
		ID: keyID, Algorithm: "RS256", State: "pending", CreatedAt: createdAt, ActivatesAt: createdAt.Add(24 * time.Hour),
	}
)

func unexpectedUseCases(t *testing.T) oauthhttp.UseCases {
	return oauthhttp.UseCases{
		RotateKey:                   unexpected[application.RotateKeyInput, application.KeyOutput](t),
		ListKeys:                    unexpected[application.ListKeysInput, []application.KeyOutput](t),
		PublishedKeys:               unexpected[application.PublishedKeysInput, application.PublishedKeysOutput](t),
		ResolveIssuer:               unexpected[application.ResolveIssuerInput, application.ResolveIssuerOutput](t),
		IssueClientCredentialsToken: unexpected[application.ClientCredentialsInput, application.TokenOutput](t),
		RedeemAuthorizationCode:     unexpected[application.AuthorizationCodeInput, application.TokenOutput](t),
		RefreshAccessToken:          unexpected[application.RefreshTokenInput, application.TokenOutput](t),
		RevokeToken:                 unexpected[application.RevokeTokenInput, application.RevokeTokenOutput](t),
		IntrospectToken:             unexpected[application.IntrospectTokenInput, application.IntrospectTokenOutput](t),
		UserInfo:                    unexpected[application.UserInfoInput, application.UserInfoOutput](t),
		Authorize:                   unexpected[application.AuthorizeInput, application.AuthorizeOutput](t),
		Resume:                      unexpected[application.ResumeInput, application.AuthorizeOutput](t),
	}
}

func TestRotateKeyResponds201(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.RotateKeyInput
	uc.RotateKey = useCase[application.RotateKeyInput, application.KeyOutput](
		func(_ context.Context, in application.RotateKeyInput) (application.KeyOutput, error) {
			got = in
			return key, nil
		})

	rec := serveAdmin(uc, http.MethodPost, keysPath)

	assertResponse(t, rec, http.StatusCreated, keyJSON)
	if got.TenantID != tenantID {
		t.Errorf("TenantID = %q, quer %q", got.TenantID, tenantID)
	}
}

func TestRotateKeyMapsErrorsToStatuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err    error
		status int
		code   string
	}{
		{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
		{domain.ErrKeyRotationPending, http.StatusConflict, "key_rotation_pending"},
		{application.ErrKeyRotationConflict, http.StatusConflict, "key_rotation_conflict"},
		{errors.New("banco fora do ar"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tt := range tests {
		uc := unexpectedUseCases(t)
		uc.RotateKey = useCase[application.RotateKeyInput, application.KeyOutput](
			func(context.Context, application.RotateKeyInput) (application.KeyOutput, error) {
				return application.KeyOutput{}, fmt.Errorf("contexto: %w", tt.err)
			})

		assertResponse(t, serveAdmin(uc, http.MethodPost, keysPath), tt.status, `{"error":"`+tt.code+`"}`)
	}
}

func TestListKeysResponds200(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	var got application.ListKeysInput
	uc.ListKeys = useCase[application.ListKeysInput, []application.KeyOutput](
		func(_ context.Context, in application.ListKeysInput) ([]application.KeyOutput, error) {
			got = in
			return []application.KeyOutput{key}, nil
		})

	rec := serveAdmin(uc, http.MethodGet, keysPath)

	assertResponse(t, rec, http.StatusOK, `{"keys":[`+keyJSON+`]}`)
	if got.TenantID != tenantID {
		t.Errorf("TenantID = %q, quer %q", got.TenantID, tenantID)
	}
}

func TestListKeysOfATenantWithoutKeysIsAnEmptyArray(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.ListKeys = useCase[application.ListKeysInput, []application.KeyOutput](
		func(context.Context, application.ListKeysInput) ([]application.KeyOutput, error) {
			return nil, nil
		})

	assertResponse(t, serveAdmin(uc, http.MethodGet, keysPath), http.StatusOK, `{"keys":[]}`)
}

func TestListKeysRespondsNotFoundForMalformedTenant(t *testing.T) {
	t.Parallel()

	uc := unexpectedUseCases(t)
	uc.ListKeys = useCase[application.ListKeysInput, []application.KeyOutput](
		func(context.Context, application.ListKeysInput) ([]application.KeyOutput, error) {
			return nil, application.ErrTenantNotFound
		})

	assertResponse(t, serveAdmin(uc, http.MethodGet, "/admin/tenants/acme/keys"), http.StatusNotFound, `{"error":"tenant_not_found"}`)
}
