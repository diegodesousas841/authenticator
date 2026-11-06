package domain

// Error é um erro de negócio. O valor é o código exposto na API, que quem a
// consome traduz: mudar um código é uma mudança incompatível (veja ADR 0009).
type Error string

func (e Error) Error() string { return string(e) }

// Code devolve o código exposto na API.
func (e Error) Code() string { return string(e) }
