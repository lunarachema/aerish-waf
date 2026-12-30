package main

// Which origins of a site are down, why, and how they come back.
//
//	unreachable  no connection is possible. Down at once; up when a connection works again.
//	silent       takes requests and does not answer. Down after originMaxFaults in a row; an
//	             open port proves nothing, so it has to answer a question and then a visitor.
//	errors       mostly answers 5xx while the others do not. Down for a while, then one
//	             visitor tries it.
//	check        the page in health_check.path fails. Only this check brings it back.
//
// Whoever was silent or answered errors gets one request at a time until it has answered
// well, and stays away longer after each relapse. With health_check.path that page alone
// decides about unreachable and silent origins.

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

const (
	originCheckTimeout = 10 * time.Second
	// originMaxFaults unanswered requests in a row take an origin out. More than one,
	// because a visitor may have found a single URL that makes the application crash.
	originMaxFaults = 3
	// originMaxCheckFaults failed health checks in a row take an origin out.
	originMaxCheckFaults = 2
	// originSlowRefusal: a failed connection that took longer was not refused, nobody was there.
	originSlowRefusal = 500 * time.Millisecond
	// originMaxAway is the longest pause of an origin that relapses again and again.
	originMaxAway = 5 * time.Minute

	// An origin is taken out for errors when at least half of at least ejectAnswers answers
	// of the last ejectSeconds were 5xx, and the others have less than half of that share.
	ejectAnswers  = 20
	ejectCompared = 5 // answers of the others that make a comparison possible
	ejectSeconds  = 10
	// ejectVisitors: whoever is bound to one origin by his cookie (sticky.go) can send it only
	// what fails. So errors of bound visitors count when they come from so many of them.
	ejectVisitors = 3
)

// originTimes are the pauses of the health code; tests make them short.
type originTimes struct {
	interval  time.Duration // between checks: health_check.interval
	quick     time.Duration // the same while no origin of the pool can be reached
	ejected   time.Duration // first pause after errors
	forgive   time.Duration // so long without a fault, and relapses are forgotten
	slowStart time.Duration // from the return of an origin to its full share
}

var defaultOriginTimes = originTimes{interval: 15 * time.Second, quick: 2 * time.Second, ejected: 10 * time.Second, forgive: 5 * time.Minute, slowStart: 30 * time.Second}

type downCause int

const (
	causeUnreachable downCause = iota
	causeSilent
	causeErrors
	causeCheck
	downCauses
)

var causeNames = [downCauses]string{"unreachable", "silent", "errors", "check"}

type originState struct {
	turn        int // smooth weighted round robin: the highest turn goes next
	faults      int // unanswered requests in a row
	checkFaults int // failed health checks in a row
	failedAt    time.Time
	lastError   string
	answers     answerWindow

	down     bool
	since    time.Time // when down last changed
	upAt     time.Time // when it came back; zero = it was never down
	cause    downCause
	away     bool              // unreachable, and to find that out takes long
	relapses int               // times silent or full of errors, without a quiet time between
	trying   int               // requests on their way to it although it is down
	trialAt  time.Time         // from then on one visitor at a time may try it; zero = never
	checkAt  time.Time         // when the next background check is due
	checking bool              // it is running
	outs     [downCauses]int64 // how often it went down, for /metrics
}

func (o *originServer) trialDue(now time.Time) bool {
	return !o.trialAt.IsZero() && !now.Before(o.trialAt)
}

// trialTime is how long the others wait for the result of a trial. A call that may go on
// for hours before its first answer must not keep a healthy origin out.
func (p *originPool) trialTime() time.Duration {
	if p.responseTimeout <= 0 {
		return originMaxAway
	}
	return p.responseTimeout + p.interval
}

func (o *originServer) badness() int {
	switch {
	case o.cause == causeErrors:
		return 0
	case o.cause == causeCheck:
		return 1
	case o.away:
		return 4
	case o.cause == causeSilent:
		return 3
	}
	return 2 // a refused connection costs no time
}

// warmth is the part of its share, in percent, that an origin gets after it came back.
// Caches are cold and connections few, and it may not be well yet.
func (p *originPool) warmth(o *originServer, now time.Time) int {
	if o.upAt.IsZero() || now.Sub(o.upAt) >= p.slowStart {
		return 100
	}
	return 10 + int(90*now.Sub(o.upAt)/p.slowStart)
}

// ---- What a request found out ------------------------------------------------------

// leave ends the attempt of v on o. Every attempt ends in exactly one of answered, failed
// and abandoned, which call it. Needs mu.
func (o *originServer) leave(v *visit) {
	if v.waiting {
		o.trying--
	}
}

// abandoned: the visitor broke the attempt off. Nobody knows what o would have said, so
// the next trial has to wait: he may have left because he waited in vain.
func (p *originPool) abandoned(o *originServer, v *visit) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o.leave(v)
	if v.trial {
		o.trialAt = time.Now().Add(p.interval)
	}
}

// answered notes that o answered a visitor.
func (p *originPool) answered(o *originServer, v *visit, status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o.leave(v)
	p.reached(o)
	o.faults = 0
	bad := brokenStatus(status)
	switch {
	case !o.down:
		p.countAnswer(o, v, bad)
	case o.cause == causeErrors:
		// Answers to questions from before it went down say nothing new.
		if v.waiting && !bad {
			p.bringBack(o)
		} else if v.trial {
			o.lastError = fmt.Sprintf("still answers with status %d", status)
			p.takeOut(o, causeErrors)
		}
	case p.checkPath != "": // only that check may bring it back
	case o.cause == causeUnreachable || v.waiting:
		p.bringBack(o)
	}
}

// reached notes that somebody got a connection to o, so nobody has to be sent away to spare
// him the wait. When it stays down, that is because of the page in health_check.path.
// Needs mu.
func (p *originPool) reached(o *originServer) {
	o.away = false
	if o.down && o.cause == causeUnreachable && p.checkPath != "" {
		o.cause = causeCheck
	}
}

func brokenStatus(status int) bool {
	return status == http.StatusInternalServerError || status >= http.StatusBadGateway && status <= http.StatusGatewayTimeout
}

// failed notes a fault of o: no answer, or not even a connection. took is how long that
// lasted.
func (p *originPool) failed(o *originServer, v *visit, unreachable bool, took time.Duration, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o.leave(v)
	p.forgiveOld(o)
	if !unreachable {
		p.reached(o)
	}
	o.faults++
	o.failedAt = time.Now()
	o.lastError = originErrorText(err)
	enough := originMaxFaults
	if o.relapses > 0 && p.checkPath == "" {
		enough = 1
	}
	switch {
	case unreachable:
		o.away = took >= originSlowRefusal
		if !o.down || o.cause != causeUnreachable {
			p.takeOut(o, causeUnreachable)
		}
	case !o.down && o.faults >= enough, v.trial:
		p.takeOut(o, causeSilent)
	case !o.down:
		if o.faults == 1 {
			log.Printf("[aerish-coraza] origin %s of %s did not answer a request: %s", o.addr, p.domain, o.lastError)
		}
		p.countAnswer(o, v, true)
	}
}

// ---- Up and down --------------------------------------------------------------------

// forgiveOld ends the memory of relapses when o was well for long enough. Needs mu.
func (p *originPool) forgiveOld(o *originServer) {
	well := o.upAt
	if o.failedAt.After(well) {
		well = o.failedAt
	}
	if !o.down && time.Since(well) >= p.forgive {
		o.relapses = 0
	}
}

// takeOut puts o out of the ordinary choice, or keeps it out for longer. Needs mu.
func (p *originPool) takeOut(o *originServer, cause downCause) {
	now := time.Now()
	if !o.down {
		o.down, o.since, o.turn = true, now, 0
		o.outs[cause]++
		log.Printf("[aerish-coraza] origin %s of %s is down: %s", o.addr, p.domain, o.lastError)
	}
	o.cause, o.trialAt, o.failedAt = cause, time.Time{}, now
	o.away = o.away && cause == causeUnreachable
	o.answers = answerWindow{}
	switch cause {
	case causeSilent:
		o.relapses++
		pause := min(p.interval<<min(o.relapses-1, 10), max(originMaxAway, p.interval))
		if p.checkPath != "" {
			break
		}
		o.checkAt = now.Add(pause)
		if o.onlyHTTP2() { // GET / may mean nothing to a gRPC service: only a visitor can tell
			o.trialAt = o.checkAt
		}
	case causeErrors:
		o.relapses++
		o.trialAt = now.Add(min(p.ejected*time.Duration(o.relapses), originMaxAway))
	default:
		if p.checkPath == "" {
			o.checkAt = now.Add(p.interval)
		}
	}
	if p.nobodyThere() {
		for _, x := range p.origins {
			if soon := now.Add(p.quick); x.checkAt.After(soon) {
				x.checkAt = soon
			}
		}
	}
	p.replan()
}

// bringBack needs mu.
func (p *originPool) bringBack(o *originServer) {
	now := time.Now()
	log.Printf("[aerish-coraza] origin %s of %s is up again after %s", o.addr, p.domain, now.Sub(o.since).Round(time.Second))
	o.down, o.since, o.upAt, o.trialAt = false, now, now, time.Time{}
	o.away, o.turn, o.faults, o.checkFaults, o.lastError = false, 0, 0, 0, ""
	o.answers = answerWindow{}
}

// nobodyThere reports whether no origin of the pool can be connected to. Needs mu.
func (p *originPool) nobodyThere() bool {
	for _, o := range p.origins {
		if !o.down || o.cause != causeUnreachable {
			return false
		}
	}
	return true
}

// originErrorText keeps an error short: some of them quote what the origin sent.
func originErrorText(err error) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	return s
}

// ---- Answers with errors ---------------------------------------------------------------

// answerWindow counts the answers of the last ejectSeconds, one place for each second.
type answerWindow struct {
	seconds [ejectSeconds]answerCount
	bound   [ejectVisitors]struct { // the last bound visitors who got errors
		visitor string
		at      int64
	}
}

type answerCount struct {
	at                 int64 // unix second
	all, bad           int
	boundAll, boundBad int // of visitors who are bound to this origin
}

func (w *answerWindow) add(now int64, v *visit, bad bool) {
	c := &w.seconds[now%ejectSeconds]
	if c.at != now {
		*c = answerCount{at: now}
	}
	if !v.bound {
		c.all++
		if bad {
			c.bad++
		}
		return
	}
	c.boundAll++
	if !bad {
		return
	}
	c.boundBad++
	visitor, oldest := addressKey(v.visitor), 0
	for i := range w.bound {
		if w.bound[i].visitor == visitor {
			oldest = i
			break
		}
		if w.bound[i].at < w.bound[oldest].at {
			oldest = i
		}
	}
	w.bound[oldest].visitor, w.bound[oldest].at = visitor, now
}

func (w *answerWindow) sum(now int64) (all, bad int) {
	visitors := 0
	for i := range w.bound {
		if w.bound[i].at > now-ejectSeconds {
			visitors++
		}
	}
	for i := range w.seconds {
		c := &w.seconds[i]
		if c.at <= now-ejectSeconds {
			continue
		}
		all += c.all
		bad += c.bad
		if visitors == ejectVisitors || c.boundBad == 0 {
			all += c.boundAll
			bad += c.boundBad
		}
	}
	return all, bad
}

// countAnswer takes o out when it mostly answers with errors and the others of its tier do
// not. When all do, the application itself is broken and nothing would be won. Never more
// than half of a tier is out at the same time. Needs mu.
func (p *originPool) countAnswer(o *originServer, v *visit, bad bool) {
	if !p.ejectErrors || len(p.origins) < 2 {
		return
	}
	now := time.Now().Unix()
	o.answers.add(now, v, bad)
	if !bad {
		return
	}
	all, broken := o.answers.sum(now)
	if all < ejectAnswers || broken*2 < all {
		return
	}
	tier, out, othersAll, othersBroken := 0, 1, 0, 0
	for _, x := range p.origins {
		if x.backup != o.backup {
			continue
		}
		tier++
		if x.down {
			out++
		} else if x != o {
			a, b := x.answers.sum(now)
			othersAll += a
			othersBroken += b
		}
	}
	if out*2 > tier || othersAll < ejectCompared || othersBroken*all*2 >= broken*othersAll {
		return
	}
	p.forgiveOld(o)
	o.lastError = fmt.Sprintf("answers with errors: %d of %d in %d seconds", broken, all, ejectSeconds)
	p.takeOut(o, causeErrors)
}

// ---- Background checks ----------------------------------------------------------------

// replan wakes the watcher because a check is due earlier than it knows.
func (p *originPool) replan() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// watch checks origins in the background until the pool is closed: with a path all of
// them, else those that are unreachable or silent.
func (p *originPool) watch() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-p.wake:
		case <-timer.C:
		}
		timer.Stop()
		if next, any := p.startChecks(); any {
			timer.Reset(next)
		}
	}
}

// startChecks starts what is due and returns the time until the next one.
func (p *originPool) startChecks() (next time.Duration, any bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, o := range p.origins {
		silent := p.checkPath == "" && o.cause == causeSilent
		if o.checking || p.checkPath == "" && (!o.down || o.cause != causeUnreachable && !silent || !o.trialAt.IsZero()) {
			continue // a trial takes the place of a check
		}
		if wait := o.checkAt.Sub(now); wait > 0 {
			if !any || wait < next {
				next, any = wait, true
			}
			continue
		}
		limit := min(originCheckTimeout, p.interval)
		if p.nobodyThere() {
			limit = min(limit, max(p.quick, time.Second))
		}
		if silent {
			if limit = originCheckTimeout; p.responseTimeout > 0 {
				limit = min(limit, p.responseTimeout)
			}
		}
		o.checking = true
		go func() { p.checked(o, silent, p.check(o, silent, limit)) }()
	}
	return next, any
}

// checked notes the result of a background check.
func (p *originPool) checked(o *originServer, silent bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.replan()
	now := time.Now()
	o.checking = false
	o.checkAt = now.Add(p.interval)
	if err == nil {
		switch {
		case p.checkPath != "":
			o.faults, o.checkFaults = 0, 0
			if o.down && o.cause != causeErrors {
				p.bringBack(o)
			}
		case o.down && silent && o.cause == causeSilent:
			o.trialAt = now // it can talk; whether its pages work a visitor finds out
		case o.down && o.cause == causeUnreachable:
			p.bringBack(o)
		}
		return
	}
	if p.checkPath == "" {
		if !o.down {
			return // a visitor was faster
		}
		o.lastError = originErrorText(err)
		if o.cause == causeSilent {
			p.takeOut(o, causeSilent)
		} else if p.nobodyThere() {
			o.checkAt = now.Add(min(p.quick, p.interval))
		}
		return
	}
	o.checkFaults++
	if p.nobodyThere() {
		o.checkAt = now.Add(min(p.quick, p.interval))
	}
	if o.checkFaults >= originMaxCheckFaults || o.down {
		o.lastError = originErrorText(err)
	}
	if o.checkFaults >= originMaxCheckFaults && (!o.down || o.cause == causeErrors) {
		p.takeOut(o, causeCheck)
	}
}

// check asks o for the health check page. Without one it opens a connection, or asks a
// silent origin for "/", where every status is a sign of life.
func (p *originPool) check(o *originServer, silent bool, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if p.checkPath == "" && !silent {
		return p.connect(ctx, o)
	}
	path := p.checkPath
	if path == "" {
		path = "/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.urlScheme()+"://"+o.addr+path, nil)
	if err != nil {
		return err
	}
	req.Host = p.hostHeader(o, p.domain)
	if strings.Contains(req.Host, "*") {
		req.Host = o.addr // a site for many names
	}
	req.Header.Set("User-Agent", "Aerish-WAF-Health-Check")
	res, err := p.transportFor(o).RoundTrip(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if p.checkPath != "" && (res.StatusCode < 200 || res.StatusCode > 399) {
		return fmt.Errorf("health check %s answered %d", p.checkPath, res.StatusCode)
	}
	return nil
}

// connect opens a connection as a request would, with TLS where the origin speaks it: a
// certificate that nobody accepts must not count as "up again".
func (p *originPool) connect(ctx context.Context, o *originServer) error {
	t := p.transportFor(o)
	c, err := t.DialContext(ctx, "tcp", o.dialAddr())
	if err != nil {
		return err
	}
	defer c.Close()
	if !o.usesTLS() {
		return nil
	}
	cfg := t.TLSClientConfig.Clone()
	if o.onlyHTTP2() {
		cfg.NextProtos = []string{"h2"}
	}
	return tls.Client(c, cfg).HandshakeContext(ctx)
}

func (p *originPool) health() []originHealth {
	p.start()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]originHealth, 0, len(p.origins))
	for _, o := range p.origins {
		h := originHealth{
			Domain: p.domain, Origin: o.scheme + "://" + o.addr, Healthy: !o.down, Backup: o.backup,
			Since: o.since.UTC().Format(time.RFC3339), outs: o.outs,
		}
		if o.down {
			h.LastError, h.Cause = o.lastError, causeNames[o.cause]
		}
		out = append(out, h)
	}
	return out
}
