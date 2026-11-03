package domain

import "errors"

// ErrInvalidPasswordHash indica um hash de senha vazio.
var ErrInvalidPasswordHash = errors.New("hash de senha vazio")

// PasswordHash é o hash da senha, codificado pelo PasswordHasher da
// aplicação. O formato é dele, e o domínio o trata como opaco. Formatado,
// aparece como [REDACTED]: um hash vazado permite atacar a senha fora do
// servidor.
type PasswordHash struct {
	value string
}

// ParsePasswordHash devolve encoded como PasswordHash.
func ParsePasswordHash(encoded string) (PasswordHash, error) {
	if encoded == "" {
		return PasswordHash{}, ErrInvalidPasswordHash
	}
	return PasswordHash{value: encoded}, nil
}

// Encoded devolve o hash codificado, para gravar e para conferir uma senha.
func (h PasswordHash) Encoded() string {
	return h.value
}

func (PasswordHash) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (PasswordHash) GoString() string {
	return redacted
}
