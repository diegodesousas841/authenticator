package clock_test

import (
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/platform/clock"
)

func TestSystemNowIsUTCWithMicrosecondPrecision(t *testing.T) {
	t.Parallel()

	before := time.Now()
	now := clock.System{}.Now()
	if now.Location() != time.UTC {
		t.Errorf("Now() em %s, quer UTC", now.Location())
	}
	if now.Nanosecond()%int(time.Microsecond) != 0 {
		t.Errorf("Now() = %s tem fração abaixo de microssegundo", now.Format(time.RFC3339Nano))
	}
	if now.Before(before.Truncate(time.Microsecond)) {
		t.Errorf("Now() = %s é anterior ao início do teste, %s", now, before)
	}
}
