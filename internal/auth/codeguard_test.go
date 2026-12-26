package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestCodeGuard(t *testing.T) {
	g := &CodeGuard{tries: map[int64][]time.Time{}, used: map[int64]map[string]time.Time{}}
	yes, no := func() bool { return true }, func() bool { return false }
	now := time.Now()
	if !g.Check(1, "111111", now, yes) || g.Check(1, "111111", now, yes) {
		t.Fatal("a code has to work once")
	}
	if !g.Check(1, "222222", now, yes) || !g.Check(1, "111111", now.Add(codeUsed), yes) {
		t.Fatal("another code, or the same one much later, is fine")
	}
	for i := 0; i < codeTries; i++ {
		g.Check(2, fmt.Sprint(i), now, no)
	}
	if g.Check(2, "333333", now, yes) {
		t.Fatal("the right code got in after too many wrong ones")
	}
	if !g.Check(3, "333333", now, yes) || !g.Check(2, "333333", now.Add(codeWindow), yes) {
		t.Fatal("other accounts and later tries aren't blocked")
	}
}

func TestLimiterCountsIPv6ByNetwork(t *testing.T) {
	l := NewPerIPLimiter(1, 2)
	if !l.Allow("2001:db8::1") || !l.Allow("2001:db8::2") || l.Allow("2001:db8::ffff:3") {
		t.Fatal("addresses of one /64 share a limit")
	}
	if !l.Allow("2001:db8:0:1::1") || !l.Allow("192.0.2.1") || !l.Allow("192.0.2.2") || !l.Allow("::ffff:192.0.2.3") {
		t.Fatal("other networks don't")
	}
	for i := 0; i < maxLimiters+10; i++ {
		l.Allow(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255))
	}
	if len(l.limiters) > maxLimiters+1 {
		t.Fatalf("%d addresses are kept", len(l.limiters))
	}
}
