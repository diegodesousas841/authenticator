package domain_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const ana = "5e2a9b1c-3d4f-4a6b-8c7d-9e0f1a2b3c01"

func TestNewSubjectAcceptsUserAndClient(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"user", "client"} {
		subject, err := domain.NewSubject(raw, ana)
		if err != nil || string(subject.Type) != raw || subject.ID.String() != ana {
			t.Errorf("NewSubject(%s) = %+v, %v", raw, subject, err)
		}
	}
}

func TestNewSubjectRejectsInvalidSubject(t *testing.T) {
	t.Parallel()

	if _, err := domain.NewSubject("group", ana); !errors.Is(err, domain.ErrInvalidSubjectType) {
		t.Errorf("tipo inválido = %v, quer ErrInvalidSubjectType", err)
	}
	if _, err := domain.NewSubject("user", "ana"); !errors.Is(err, domain.ErrInvalidSubjectID) {
		t.Errorf("ID inválido = %v, quer ErrInvalidSubjectID", err)
	}
}
