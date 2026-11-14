package application

// redacted substitui a chave privada em qualquer formatação.
const redacted = "[REDACTED]"

// PrivateKey é a chave privada em claro, codificada pela infraestrutura. Ela só
// passa do KeyGenerator ao KeySealer e nunca é gravada. Formatada, aparece
// como [REDACTED].
type PrivateKey struct {
	encoded []byte
}

// NewPrivateKey devolve encoded como PrivateKey.
func NewPrivateKey(encoded []byte) PrivateKey {
	return PrivateKey{encoded: encoded}
}

// Encoded devolve a chave codificada, só para quem a cifra.
func (k PrivateKey) Encoded() []byte {
	return k.encoded
}

func (PrivateKey) String() string {
	return redacted
}

// GoString cobre o %#v, que ignora String.
func (PrivateKey) GoString() string {
	return redacted
}
