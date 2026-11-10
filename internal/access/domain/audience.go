package domain

import (
	"fmt"
	"net/url"
	"strings"
)

// MaxAudienceLength limita o identificador de uma API, que viaja em todo token.
const MaxAudienceLength = 255

const (
	// ErrInvalidAudience indica um identificador que não é uma URL https, ou que
	// tem credenciais, query ou fragmento.
	ErrInvalidAudience Error = "invalid_audience"
	// ErrAudienceTooLong indica um identificador com mais de MaxAudienceLength
	// caracteres.
	ErrAudienceTooLong Error = "audience_too_long"
)

// Audience é o identificador de uma API, que vira o aud do token.
type Audience struct {
	value string
}

// NewAudience valida raw e o devolve como Audience. A comparação com o aud é
// exata, então raw é guardado como veio.
func NewAudience(raw string) (Audience, error) {
	if len(raw) > MaxAudienceLength {
		return Audience{}, fmt.Errorf("%w: %d caracteres", ErrAudienceTooLong, len(raw))
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return Audience{}, fmt.Errorf("%w: %q: %w", ErrInvalidAudience, raw, err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || strings.ContainsAny(raw, "?#") {
		return Audience{}, fmt.Errorf("%w: %q", ErrInvalidAudience, raw)
	}
	return Audience{value: raw}, nil
}

func (a Audience) String() string {
	return a.value
}
