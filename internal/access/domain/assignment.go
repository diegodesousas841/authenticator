package domain

import (
	"fmt"
	"time"
)

const (
	// ErrInvalidSubjectType indica um tipo de sujeito que não é user nem client.
	ErrInvalidSubjectType Error = "invalid_subject_type"
	// ErrInvalidSubjectID indica um ID de sujeito fora da forma canônica de UUID.
	ErrInvalidSubjectID Error = "invalid_subject_id"
)

// SubjectType diz quem recebe um papel. Usuários entram por authorization_code,
// e clients, por client_credentials (veja ADR 0006).
type SubjectType string

const (
	// SubjectUser é um usuário do contexto identity.
	SubjectUser SubjectType = "user"
	// SubjectClient é um client do contexto client.
	SubjectClient SubjectType = "client"
)

// Subject é quem recebe um papel.
type Subject struct {
	Type SubjectType
	ID   SubjectID
}

// SubjectID identifica o sujeito no contexto dele.
type SubjectID struct {
	value string
}

func (id SubjectID) String() string {
	return id.value
}

// NewSubject valida o tipo e o ID e devolve o Subject. Se ele existe, quem
// confere é a aplicação.
func NewSubject(rawType, rawID string) (Subject, error) {
	subjectType := SubjectType(rawType)
	if subjectType != SubjectUser && subjectType != SubjectClient {
		return Subject{}, fmt.Errorf("%w: %q", ErrInvalidSubjectType, rawType)
	}
	if !uuidPattern.MatchString(rawID) {
		return Subject{}, fmt.Errorf("%w: %q", ErrInvalidSubjectID, rawID)
	}
	return Subject{Type: subjectType, ID: SubjectID{value: rawID}}, nil
}

// Assignment dá um papel a um sujeito.
type Assignment struct {
	TenantID  TenantID
	RoleID    RoleID
	Subject   Subject
	CreatedAt time.Time
}
