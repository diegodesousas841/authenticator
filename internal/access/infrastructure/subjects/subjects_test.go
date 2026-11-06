package subjects_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
	"github.com/diegodesousas841/authenticator/internal/access/infrastructure/subjects"
	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
)

const (
	tenantA = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	anaID   = "5e2a9b1c-3d4f-4a6b-8c7d-9e0f1a2b3c01"
)

var errBoom = errors.New("falha simulada")

type fakeUsers struct{ err error }

func (f fakeUsers) Execute(_ context.Context, in identityapp.GetUserInput) (identityapp.UserOutput, error) {
	if in.TenantID != tenantA || in.ID != anaID {
		return identityapp.UserOutput{}, errBoom
	}
	return identityapp.UserOutput{}, f.err
}

type fakeClients struct{ err error }

func (f fakeClients) Execute(_ context.Context, in clientapp.GetClientInput) (clientapp.ClientOutput, error) {
	if in.TenantID != tenantA || in.ID != anaID {
		return clientapp.ClientOutput{}, errBoom
	}
	return clientapp.ClientOutput{}, f.err
}

func TestCheckerExists(t *testing.T) {
	t.Parallel()

	missingUser := fmt.Errorf("contexto: %w", identityapp.ErrUserNotFound)
	missingClient := fmt.Errorf("contexto: %w", clientapp.ErrClientNotFound)
	tests := []struct {
		name        string
		subjectType string
		checker     subjects.Checker
		want        bool
		wantErr     error
	}{
		{"usuário existe", "user", subjects.NewChecker(fakeUsers{}, fakeClients{err: errBoom}), true, nil},
		{"usuário não existe", "user", subjects.NewChecker(fakeUsers{err: missingUser}, fakeClients{}), false, nil},
		{"erro ao ler usuário", "user", subjects.NewChecker(fakeUsers{err: errBoom}, fakeClients{}), false, errBoom},
		{"client existe", "client", subjects.NewChecker(fakeUsers{err: errBoom}, fakeClients{}), true, nil},
		{"client não existe", "client", subjects.NewChecker(fakeUsers{}, fakeClients{err: missingClient}), false, nil},
		{"erro ao ler client", "client", subjects.NewChecker(fakeUsers{}, fakeClients{err: errBoom}), false, errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tenantID, err := domain.ParseTenantID(tenantA)
			if err != nil {
				t.Fatalf("ParseTenantID: %v", err)
			}
			subject, err := domain.NewSubject(tt.subjectType, anaID)
			if err != nil {
				t.Fatalf("NewSubject: %v", err)
			}
			got, err := tt.checker.Exists(t.Context(), tenantID, subject)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("Exists = %v, %v; quer %v, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
