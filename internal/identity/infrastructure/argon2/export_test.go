package argon2

// NewUncheckedHasher pula o piso de parâmetros, para que os testes rodem com
// parâmetros leves.
func NewUncheckedHasher(params Params, maxConcurrent int) *Hasher {
	return newHasher(params, maxConcurrent)
}

// HoldSlot ocupa uma vaga de hash até release ser chamada.
func (h *Hasher) HoldSlot() (release func()) {
	h.slots <- struct{}{}
	return func() { <-h.slots }
}
