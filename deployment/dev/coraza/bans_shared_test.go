package main

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const banAttack = "/?q=1%27%20OR%201=1--%20-"

// banLabs starts engines that share one Redis, with bans after four attacks.
func banLabs(t *testing.T, addr string, n int) []*originLab {
	t.Helper()
	o := []origin{testOrigin(t, answer("ok"))}
	settings := &engineSettings{ControlKey: strings.Repeat("k", 40)}
	settings.AutoBan.Enabled, settings.AutoBan.Blocks, settings.AutoBan.Exempt = true, 4, []string{"203.0.113.77"}
	labs := make([]*originLab, n)
	for i := range labs {
		labs[i], _ = redisLab(t, addr, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: o})
		labs[i].e.settings.cur.Store(settings)
	}
	return labs
}

func (l *originLab) asVisitor(ip, path string) int {
	l.t.Helper()
	return l.get("a.test", path, "X-Forwarded-For", ip, "User-Agent", "Mozilla/5.0", "Accept", "*/*")
}

// soon waits until an engine answers a visitor with want, three seconds at most.
func (l *originLab) soon(ip string, want int) {
	l.t.Helper()
	got := 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if got = l.asVisitor(ip, "/"); got == want {
			return
		}
	}
	l.t.Errorf("%s still gets %d after 3 s, want %d", ip, got, want)
}

func (l *originLab) lift(ip string) int {
	code, _ := l.control(http.MethodDelete, "/bans/"+ip, strings.Repeat("k", 40), "")
	return code
}

func TestBansCountOnEveryEngine(t *testing.T) {
	port, _ := startRedis(t)
	labs := banLabs(t, "127.0.0.1:"+port, 2)
	a, b := labs[0], labs[1]
	const attacker, office = "203.0.113.5", "203.0.113.77"
	for range 2 { // no engine alone has seen enough
		a.asVisitor(attacker, banAttack)
		b.asVisitor(attacker, banAttack)
	}
	for range 6 {
		a.asVisitor(office, banAttack)
	}
	a.soon(attacker, 403)
	b.soon(attacker, 403)
	if x, y := a.asVisitor(office, "/"), b.asVisitor("203.0.113.6", "/"); x != 200 || y != 200 {
		t.Errorf("exempt %d, somebody else %d", x, y)
	}
	for i, lab := range labs {
		if _, body := lab.control("GET", "/bans", strings.Repeat("k", 40), ""); strings.Count(body, `"ip"`) != 1 || !strings.Contains(body, `"ip":"`+attacker+`"`) || !strings.Contains(body, "sql") {
			t.Errorf("engine %d lists %s", i, body)
		}
	}
	// An engine that starts later knows him, too.
	c := banLabs(t, "127.0.0.1:"+port, 1)[0]
	c.soon(attacker, 403)

	if code := c.lift(attacker); code != 200 {
		t.Fatalf("lift: %d", code)
	}
	for _, lab := range []*originLab{a, b, c} {
		lab.soon(attacker, 200)
	}
	time.Sleep(2*banRefresh + 200*time.Millisecond)
	for i, lab := range []*originLab{a, b, c} {
		if s := lab.asVisitor(attacker, "/"); s != 200 {
			t.Errorf("the ban came back to engine %d: %d", i, s)
		}
	}
	if code := a.lift(attacker); code != 404 {
		t.Errorf("lifted twice: %d", code)
	}
}

// Without Redis every engine bans for itself at once, and what happened meanwhile, bans and
// their end, reaches the others afterwards.
func TestBansWhileRedisIsAway(t *testing.T) {
	port, _ := startRedis(t)
	proxy := newSlowRedis(t, port)
	labs := banLabs(t, proxy.addr, 2)
	a, b := labs[0], labs[1]
	attack := func(ip string) {
		for range 4 {
			a.asVisitor(ip, banAttack)
		}
	}
	attack("203.0.113.5")
	b.soon("203.0.113.5", 403)

	proxy.gone.Store(true)
	attack("203.0.113.6")
	if s := a.asVisitor("203.0.113.6", "/"); s != 403 {
		t.Errorf("not banned without Redis: %d", s)
	}
	if code := a.lift("203.0.113.5"); code != 200 {
		t.Errorf("lift without Redis: %d", code)
	}
	if s := a.asVisitor("203.0.113.5", "/"); s != 200 {
		t.Errorf("after lifting: %d", s)
	}
	proxy.gone.Store(false)
	b.soon("203.0.113.6", 403)
	b.soon("203.0.113.5", 200)
	if s := a.asVisitor("203.0.113.5", "/"); s != 200 {
		t.Errorf("the ban came back: %d", s)
	}
}

// Visitors never wait for the exchange.
func TestBansDoNotWaitForRedis(t *testing.T) {
	port, _ := startRedis(t)
	proxy := newSlowRedis(t, port)
	lab := banLabs(t, proxy.addr, 1)[0]
	proxy.delay.Store(int64(5 * time.Second))
	settings := lab.e.settings.get()
	start := time.Now()
	for i := range 2000 {
		ip := net.IPv4(198, 51, byte(i>>8), byte(i))
		lab.e.bans.attack(settings, ip, "sqli")
		lab.e.bans.check(settings, ip)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("2000 attacks took %s", took)
	}
}

// Bans end in Redis as well, and switched off means that nothing is shared.
func TestSharedBansEnd(t *testing.T) {
	port, _ := startRedis(t)
	lab := banLabs(t, "127.0.0.1:"+port, 1)[0]
	s, ctx := lab.e.sharedBans, context.Background()
	keys := func() []string {
		return slices.DeleteFunc(s.client.Keys(ctx, "*bans*").Val(), func(key string) bool { return key == s.key+":mark" }) // no ban
	}
	s.count("203.0.113.9", attackCount{attacks: 1, limit: 1, window: time.Minute, duration: 300 * time.Millisecond, ip: "203.0.113.9", reason: "two words"})
	lab.soon("203.0.113.9", 403)
	lab.soon("203.0.113.9", 200)
	if k := keys(); len(k) != 0 {
		t.Errorf("left in Redis: %v", k)
	}
	off := *lab.e.settings.get()
	off.AutoBan.Enabled = false
	lab.e.settings.cur.Store(&off)
	for range 6 {
		lab.asVisitor("203.0.113.5", banAttack)
	}
	time.Sleep(200 * time.Millisecond)
	if k := keys(); len(k) != 0 || lab.asVisitor("203.0.113.5", "/") != 200 {
		t.Errorf("switched off, but in Redis: %v", k)
	}
}

// A Redis that starts again empty is no reason to let everybody go: every engine still knows
// the bans, and tells them again. Lifting works afterwards, too.
func TestBansOutliveTheDataOfRedis(t *testing.T) {
	port, _ := startRedis(t)
	labs := banLabs(t, "127.0.0.1:"+port, 2)
	a, b := labs[0], labs[1]
	const attacker = "203.0.113.5"
	for range 4 {
		a.asVisitor(attacker, banAttack)
	}
	b.soon(attacker, 403)
	s, ctx := a.e.sharedBans, context.Background()
	if err := s.client.FlushAll(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(4 * banRefresh); s.client.HLen(ctx, s.key).Val() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody told Redis about the ban again")
		}
	}
	for i, lab := range labs {
		if got := lab.asVisitor(attacker, "/"); got != 403 {
			t.Errorf("engine %d: %d", i, got)
		}
	}
	b.lift(attacker)
	a.soon(attacker, 200)
}
