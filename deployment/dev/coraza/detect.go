package main

// The attack inspection of one request: OWASP CRS and the Aerish rules in Coraza.
//
// Coraza is driven by hand and not with its http middleware, because that reports neither
// which rule matched nor anything at all in monitor mode, and holds whole bodies in
// memory. How a body is taken apart is in bodyguard.go.

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// detectResult is the structured outcome of running a request through Coraza. The caller
// maps it onto a wafEvent for the ClickHouse pipeline.
type detectResult struct {
	Status   int    // final HTTP status sent to the client
	Blocked  bool   // true if Coraza interrupted the request (block mode)
	Detected bool   // true if rules matched but the request was NOT blocked (monitor mode)
	Action   string // "blocked" | "detected" | "allowed"
	RuleID   string // the top (highest-severity) matched CRS rule id, e.g. "942100"
	Threat   string // sql_injection | xss | rce | lfi | protocol | ... | waf | none
	Severity string // critical | warning | info | ...
	// MatchedVars lists WHERE the attack rules matched, as "rule VARIABLE:key" (e.g.
	// "930120 REQUEST_COOKIES:__Secure-next-auth.session-token"). Names only, never
	// values, so it is safe for the local security log (see matchedVarNames).
	MatchedVars string
	Detail      string // why a file was refused; words of ours only
	Aborted     bool   // the answer broke off; the caller must pass that on
	inAnswer    bool   // nothing in the request matched, only rules about the answer
}

// detectRecorder remembers the status of the answer. Everything goes straight through, also
// Flush for streams and Hijack for WebSockets.
type detectRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
	socket *socketGuard // nil = after an upgrade nobody looks at what the visitor sends
	// decided hears that the status is known, or that the connection is no longer one of HTTP.
	// nil = nobody.
	decided func()
}

func (d *detectRecorder) decide(status int) {
	d.status, d.wrote = status, true
	if d.decided != nil {
		d.decided()
	}
}

func (d *detectRecorder) WriteHeader(code int) {
	if !d.wrote && (code >= 200 || code == http.StatusSwitchingProtocols) { // 100 to 103 only announce the answer
		d.decide(code)
	}
	d.ResponseWriter.WriteHeader(code)
}

func (d *detectRecorder) Write(b []byte) (int, error) {
	if !d.wrote {
		d.decide(http.StatusOK)
	}
	return d.ResponseWriter.Write(b)
}

func (d *detectRecorder) Flush() {
	if f, ok := d.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack preserves WebSocket / HTTP Upgrade support for the reverse proxy.
func (d *detectRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := d.ResponseWriter.(http.Hijacker); ok {
		conn, rw, err := h.Hijack()
		if err == nil {
			conn = d.socket.guard(conn)
			if d.decided != nil {
				d.decided()
			}
		}
		return conn, rw, err
	}
	return nil, nil, http.ErrNotSupported
}

// inspect runs one request through this site's WAF and, unless it is blocked, to the
// origin. It counts and records nothing, because self-tests use it as well.
func (sh *siteHandler) inspect(upstream http.Handler, w http.ResponseWriter, r *http.Request, requestID string) detectResult {
	in := &inspection{waf: sh.waf(), r: r, exceptions: sh.exceptions.forRequest(r), uploads: sh.uploads, grpc: sh.grpcCall(r)}
	return in.serve(upstream, w)
}

// serveCoraza is inspect without a site.
func serveCoraza(waf coraza.WAF, upstream http.Handler, w http.ResponseWriter, r *http.Request, requestID string) detectResult {
	in := &inspection{waf: waf, r: r}
	return in.serve(upstream, w)
}

// passThrough serves a request that is not inspected.
func passThrough(upstream http.Handler, w http.ResponseWriter, r *http.Request) detectResult {
	rec := &detectRecorder{ResponseWriter: w, status: http.StatusOK}
	aborted := serveThrough(upstream, rec, r)
	return detectResult{Status: rec.status, Action: "allowed", Threat: "none", Severity: "info", Aborted: aborted}
}

// inspection is one request on its way through the rules.
type inspection struct {
	waf        coraza.WAF // nil = the rules of the site could not be loaded: only pass on
	r          *http.Request
	exceptions []compiledException
	uploads    *uploadRules // nil = the content of files is not checked
	grpc       bool         // a call on a gRPC route: the body is a stream of messages

	mu     sync.Mutex // later parts of a body are checked while the origin already answers
	found  *detectResult
	upload *uploadProblem
	busy   bool // a later part was not checked, so the request was broken off
}

func (in *inspection) serve(upstream http.Handler, w http.ResponseWriter) detectResult {
	if in.waf == nil {
		return passThrough(upstream, w, in.r)
	}
	var tx types.Transaction
	defer func() {
		if tx != nil {
			endTransaction(tx)
		}
	}()
	// Headers and body are checked in turns of their own, because the visitor may need long
	// to send the body.
	off, body := false, !in.grpc && in.r.Body != nil && in.r.Body != http.NoBody
	err := inTurn(in.r, turn{heavy: heavyHeaders(in.r)}, func() {
		tx = in.newTransaction()
		if off = tx.IsRuleEngineOff(); off || in.readHeaders(tx) != nil {
			body = false
			return
		}
		if in.grpc {
			in.readCall(tx)
		} else if !body {
			in.checkFields(tx, in.withArguments(newFieldBatch()))
		}
	})
	if err == nil && body {
		tx, err = in.awaitBody(tx)
	}
	switch {
	case err != nil:
		return in.unread(w, err)
	case off:
		return passThrough(upstream, w, in.r)
	}
	if stop := tx.Interruption(); stop != nil {
		res := blockedResult(tx, stop)
		writeBlock(w, in.r, res.Status)
		return res
	}
	if in.blocksUpload() {
		writeBlock(w, in.r, http.StatusForbidden)
		return in.uploadResult()
	}

	q := reqFrom(in.r.Context())
	if busy := q.takePlace(); busy != nil {
		return in.unread(w, busy)
	}
	rec := &detectRecorder{ResponseWriter: w, status: http.StatusOK}
	if q != nil && q.socket != nil {
		rec.socket = q.socket
		q.socket.begin(in)
		defer q.socket.close()
	}
	judge := &answerJudge{in: in, tx: tx}
	tx = nil // it ends that from now on
	defer func() { judge.of(rec.status) }()
	defer time.AfterFunc(longAnswer, judge.hurry).Stop()
	rec.decided = func() { judge.of(rec.status) }
	aborted := serveThrough(upstream, rec, in.r)
	rec.socket.close()
	if in.brokenOff() {
		res := busyResult()
		res.Aborted = aborted
		return res
	}
	res := in.result(judge.of(rec.status))
	res.Aborted = aborted
	if !res.Blocked {
		res.Status = rec.status
	}
	return res
}

// lateBody: most forms are there at once.
const lateBody = time.Second

// longAnswer: an origin that takes longer has a slow page, or lets the visitor wait for news.
const longAnswer = time.Second

// answerJudge lets the rules see the status of the answer, and ends the transaction as soon as it
// can. What the rules remember of a request is the largest part of its memory, 80 KB to a few
// hundred, and thousands may wait: for an origin that is silent, for a visitor who takes his answer
// slowly or not at all, in a WebSocket that is open for days.
type answerJudge struct {
	in *inspection

	mu     sync.Mutex
	tx     types.Transaction // nil = ended
	early  *detectResult     // what they say of every answer that is no error of the server
	result *detectResult
}

// of returns what the rules found, now that the status is known.
func (j *answerJudge) of(status int) detectResult {
	j.mu.Lock()
	defer j.mu.Unlock()
	switch {
	case j.result != nil:
		return *j.result
	case j.early == nil:
		j.end(status)
	case status >= 500 && !j.early.Detected:
		// Only this has a rule of its own. It needs what those about the headers have set up.
		j.tx = j.in.newTransaction()
		j.in.readHeaders(j.tx)
		j.end(status)
	default:
		j.result = j.early
	}
	return *j.result
}

func (j *answerJudge) end(status int) {
	res := judgeAnswer(j.tx, status, j.in.r.Proto)
	endTransaction(j.tx)
	j.tx, j.result = nil, &res
}

// hurry is called when the origin takes long.
func (j *answerJudge) hurry() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.result == nil && j.early == nil {
		j.end(http.StatusOK)
		j.early, j.result = j.result, nil
	}
}

// judgeAnswer lets the rules see the status of the answer. The visitor has that already, so
// they can only record.
func judgeAnswer(tx types.Transaction, status int, proto string) detectResult {
	tx.ProcessResponseHeaders(status, proto)
	if status >= 500 {
		// The body of the answer is not given to Coraza, so of the rules about it only the sum
		// of the outbound score is left to do, and only an error page has one (950100).
		_, _ = tx.ProcessResponseBody()
	}
	return rulesResult(tx)
}

// rulesResult is what the rules found in a request that went to the application.
func rulesResult(tx types.Transaction) detectResult {
	res := detectedResult(tx)
	if stop := tx.Interruption(); stop != nil {
		// A rule about the answer, so nothing was blocked.
		res = blockedResult(tx, stop)
		res.Action, res.Blocked, res.Detected = "detected", false, true
	}
	return res
}

func (in *inspection) newTransaction() types.Transaction {
	tx := in.waf.NewTransaction()
	rxBegin(tx)
	return tx
}

func endTransaction(tx types.Transaction) {
	tx.ProcessLogging()
	_ = tx.Close()
	rxEnd(tx)
}

func (in *inspection) readHeaders(tx types.Transaction) *types.Interruption {
	r := in.r
	exempt(tx, in.exceptions)
	client, port := splitHostPort(r.RemoteAddr)
	tx.ProcessConnection(client, port, "", 0)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
	for name, values := range r.Header {
		for _, v := range values {
			if in.grpc && name == "Content-Type" {
				v = grpcType.ReplaceAllString(v, "application/grpc$2") // CRS knows no "+proto"
			}
			tx.AddRequestHeader(name, v)
		}
	}
	// net/http keeps these two apart from the other headers.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	if len(r.TransferEncoding) > 0 {
		tx.AddRequestHeader("Transfer-Encoding", r.TransferEncoding[0])
	}
	in.spareSecrets(tx)
	return tx.ProcessRequestHeaders()
}

// awaitBody checks the first part of the body and puts a guard in front of the rest. An error
// means that nothing was checked: the body broke off, or the engine has too much to do.
//
// A visitor may send it slowly, or on thousands of streams at the same time. What the rules remember
// of the headers does not wait for that longer than lateBody: then they look at them once more. So
// the transaction that is returned can be another one, or nil after an error.
func (in *inspection) awaitBody(tx types.Transaction) (types.Transaction, error) {
	var mu sync.Mutex
	needed := false
	defer time.AfterFunc(lateBody, func() {
		mu.Lock()
		defer mu.Unlock()
		if !needed {
			endTransaction(tx)
			tx = nil
		}
	}).Stop()
	need := func() types.Transaction {
		mu.Lock()
		defer mu.Unlock()
		needed = true
		return tx
	}
	in.upload = checkRawUpload(in.uploads, in.r)
	first := newFieldBatch()
	guard := newBodyGuard(in.r, in.uploads)
	unread := guard.unreadPage(in.r)
	if guard != nil {
		guard.fields.known = fieldBatchFor(in.waf).known
		first = guard.readFirst()
		if err := guard.brokenOff(); err != nil {
			return need(), err
		}
		guard.check = in.checkLaterPart
		in.r.Body = guard
	}
	if unread {
		first.problem(problemPage)
	}
	in.noteUpload(first)
	in.withArguments(first)
	// The rules of this phase look at the arguments and cookies as well.
	size, values := headerCost(in.r)
	if err := inTurn(in.r, turn{holding: true, heavy: heavyHeaders(in.r) || heavy(size+first.size, values+first.values())}, func() {
		if need() == nil {
			tx = in.newTransaction()
			in.readHeaders(tx) // they found nothing before
		}
		in.checkFields(tx, first)
	}); err != nil {
		return need(), err
	}
	if guard != nil {
		guard.firstIsClean()
	}
	return tx, nil
}

// withArguments refuses an address with too many arguments.
func (in *inspection) withArguments(b *fieldBatch) *fieldBatch {
	if strings.Count(in.r.URL.RawQuery, "&") >= queryArguments {
		b.problem(problemArguments)
	}
	return b
}

func (b *fieldBatch) values() int { return len(b.args) + len(b.headers) + len(b.files) }

// memory is how much the batch takes, with what is remembered of the values before it.
func (b *fieldBatch) memory() int {
	n := b.size + b.joined.Cap() + 48*b.values()
	if b.known != nil {
		n += 40 * len(b.known.seen)
	}
	return n
}

// unread answers a request that was not checked. The origin never heard of it.
func (in *inspection) unread(w http.ResponseWriter, err error) detectResult {
	var busy *busyError
	if errors.As(err, &busy) {
		writeBusy(w, in.r, busy)
		return busyResult()
	}
	res := detectResult{Status: http.StatusBadRequest, Action: "allowed", Threat: "none", Severity: "info"}
	broken := originAttempt{body: &clientBody{err: err}} // the same answer as when the rest of a body breaks off
	err = broken.clientFault(in.r, err)
	var fault *clientFault
	if errors.As(err, &fault) {
		res.Status = fault.status
	}
	originFailed(w, in.r, err)
	return res
}

// checkFields runs the rules of phase 2 over a batch.
func (in *inspection) checkFields(tx types.Transaction, b *fieldBatch) *types.Interruption {
	b.flush()
	in.joinSilent(tx, b)
	for _, a := range b.args {
		tx.AddPostRequestArgument(a.name, a.value)
	}
	for _, name := range b.problems {
		tx.AddPostRequestArgument(problemArg, name)
	}
	if state, ok := tx.(plugintypes.TransactionState); ok {
		vars := state.Variables()
		for _, h := range b.headers {
			vars.MultipartPartHeaders().Add(h.name, h.value)
		}
		for _, f := range b.files {
			vars.Files().Add("", f.value)
			vars.FilesNames().Add("", f.name)
		}
		if kind, ok := vars.RequestBodyProcessor().(interface{ Set(string) }); ok && b.xml {
			kind.Set("XML") // Coraza knows only text/xml and application/xml, not image/svg+xml
		}
	}
	if len(b.form) > 0 {
		if stop, _, _ := tx.WriteRequestBody(b.form); stop != nil {
			return stop
		}
	}
	in.spareSecretFields(tx, b)
	stop, _ := tx.ProcessRequestBody()
	return stop
}

// checkLaterPart is called while the body is on its way to the origin.
func (in *inspection) checkLaterPart(b *fieldBatch) error {
	var attack error
	err := inTurn(in.r, turn{heavy: heavy(b.size, b.values()), begun: true}, func() { attack = in.checkPart(b) })
	if err == nil {
		return attack
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.busy = in.busy || errors.As(err, new(*busyError))
	return err
}

// brokenOff says that the engine had too much to do for the rest of a request in which
// nothing was found. Its status is our own, so no rule has to judge it.
func (in *inspection) brokenOff() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return (in.busy || bodyRefusal(in.r) != nil) && in.found == nil && in.upload == nil
}

func (in *inspection) checkPart(b *fieldBatch) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.noteUpload(b); in.blocksUpload() {
		return attackInBody{status: http.StatusForbidden}
	}
	tx := in.newTransaction()
	defer endTransaction(tx)
	if in.readHeaders(tx) == nil {
		in.checkFields(tx, b)
	}
	if stop := tx.Interruption(); stop != nil {
		res := blockedResult(tx, stop)
		in.found = &res
		return attackInBody{status: res.Status}
	}
	if res := detectedResult(tx); res.Detected && in.found == nil {
		in.found = &res
	}
	return nil
}

// result is what is known at the end of the request. res is what the rules found, without
// later parts of the body and without the messages of a WebSocket.
func (in *inspection) result(res detectResult) detectResult {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.found != nil && in.found.Blocked {
		return *in.found
	}
	if in.blocksUpload() {
		return in.uploadResult()
	}
	// An attack that is only watched often ends in an error page. What the visitor sent comes
	// before what was found in that answer.
	switch {
	case res.Detected && !res.inAnswer:
		return res
	case in.found != nil:
		return *in.found
	case in.upload != nil:
		return in.uploadResult()
	}
	return res
}

// noteUpload keeps the first file of the request that is not what it says.
func (in *inspection) noteUpload(b *fieldBatch) {
	if in.upload == nil {
		in.upload = b.upload
	}
}

func (in *inspection) blocksUpload() bool { return in.upload != nil && in.uploads.block }

func (in *inspection) uploadResult() detectResult {
	res := detectResult{
		Action: "detected", Detected: true, RuleID: in.upload.rule, Threat: "upload",
		Severity: "warning", Detail: in.upload.detail,
	}
	if in.uploads.block {
		res.Action, res.Detected, res.Blocked, res.Status = "blocked", false, true, http.StatusForbidden
	}
	return res
}

func detectedResult(tx types.Transaction) detectResult {
	sum := summarize(tx.MatchedRules())
	if sum.ruleID == "" {
		return detectResult{Action: "allowed", Threat: "none", Severity: "info"}
	}
	return detectResult{
		Detected: true, Action: "detected", RuleID: sum.ruleID, Threat: sum.threat,
		Severity: sum.severity, MatchedVars: sum.where, inAnswer: sum.inAnswer,
	}
}

func blockedResult(tx types.Transaction, stop *types.Interruption) detectResult {
	sum := summarize(tx.MatchedRules())
	res := detectResult{
		Status: stop.Status, Blocked: true, Action: "blocked", RuleID: sum.ruleID, Threat: sum.threat,
		Severity: sum.severity, MatchedVars: sum.where, inAnswer: sum.inAnswer,
	}
	if res.Status == 0 {
		res.Status = http.StatusForbidden
	}
	if res.RuleID == "" { // a rule that is not about an attack, for example an unreadable body
		res.Threat, res.Severity = "waf", "critical"
		if stop.RuleID > 0 {
			res.RuleID = strconv.Itoa(stop.RuleID)
		}
	}
	return res
}

// splitHostPort splits a RemoteAddr ("ip:port", or "[v6]:port") into ip + numeric port.
// It tolerates a bare IP with no port.
func splitHostPort(remoteAddr string) (string, int) {
	if remoteAddr == "" {
		return "", 0
	}
	idx := strings.LastIndexByte(remoteAddr, ':')
	if idx == -1 {
		return remoteAddr, 0
	}
	host := remoteAddr[:idx]
	// Strip IPv6 brackets if present.
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	port, _ := strconv.Atoi(remoteAddr[idx+1:])
	return host, port
}
