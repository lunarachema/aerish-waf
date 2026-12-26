package main

// The attack inspection of one request: OWASP CRS and the Aerish rules in Coraza.
//
// Coraza is driven by hand and not with its http middleware, because that reports neither
// which rule matched nor anything at all in monitor mode, and holds whole bodies in
// memory. How a body is taken apart is in bodyguard.go.

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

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

// detectRecorder captures the upstream response status while passing writes straight
// through. It deliberately mirrors main.go's statusRecorder (Flush/Hijack passthrough
// for streaming + WebSocket upgrades) so behaviour is identical when swapped in, but is
// defined here to satisfy the "do not edit main.go" constraint.
type detectRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (d *detectRecorder) WriteHeader(code int) {
	if !d.wrote && (code >= 200 || code == http.StatusSwitchingProtocols) { // 100 to 103 only announce the answer
		d.status = code
		d.wrote = true
	}
	d.ResponseWriter.WriteHeader(code)
}

func (d *detectRecorder) Write(b []byte) (int, error) {
	if !d.wrote {
		d.status = http.StatusOK
		d.wrote = true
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
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

// inspect runs one request through this site's WAF and, unless it is blocked, to the
// origin. It counts and records nothing, because self-tests use it as well.
func (sh *siteHandler) inspect(upstream http.Handler, w http.ResponseWriter, r *http.Request, requestID string) detectResult {
	in := &inspection{waf: sh.waf, r: r, exceptions: sh.exceptions.forRequest(r), uploads: sh.uploads, grpc: sh.grpcCall(r)}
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
	exceptions []scopedException
	uploads    *uploadRules // nil = the content of files is not checked
	grpc       bool         // a call on a gRPC route: the body is a stream of messages

	mu     sync.Mutex // later parts of a body are checked while the origin already answers
	found  *detectResult
	upload *uploadProblem
}

func (in *inspection) serve(upstream http.Handler, w http.ResponseWriter) detectResult {
	if in.waf == nil {
		return passThrough(upstream, w, in.r)
	}
	tx := in.newTransaction()
	defer endTransaction(tx)
	if tx.IsRuleEngineOff() {
		return passThrough(upstream, w, in.r)
	}
	if in.readHeaders(tx) == nil {
		in.readBody(tx)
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

	rec := &detectRecorder{ResponseWriter: w, status: http.StatusOK}
	aborted := serveThrough(upstream, rec, in.r)
	// The answer is with the visitor already: these rules can only record.
	tx.ProcessResponseHeaders(rec.status, in.r.Proto)
	_, _ = tx.ProcessResponseBody()
	res := in.result(tx)
	res.Aborted = aborted
	if !res.Blocked {
		res.Status = rec.status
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
	return tx.ProcessRequestHeaders()
}

// readBody checks the first part of the body and puts a guard in front of the rest.
func (in *inspection) readBody(tx types.Transaction) {
	if in.grpc {
		in.readCall(tx)
		return
	}
	first := newFieldBatch()
	var guard *bodyGuard
	if in.r.Body != nil && in.r.Body != http.NoBody {
		in.upload = checkRawUpload(in.uploads, in.r)
		if guard = newBodyGuard(in.r, in.uploads); guard != nil {
			first = guard.readFirst()
			guard.check = in.checkLaterPart
			in.r.Body = guard
		}
	}
	if strings.Count(in.r.URL.RawQuery, "&") >= queryArguments {
		first.problem(problemArguments)
	}
	in.noteUpload(first)
	inTurn(first.size, func() { checkFields(tx, first) })
	if guard != nil {
		guard.firstIsClean()
	}
}

// checkFields runs the rules of phase 2 over a batch.
func checkFields(tx types.Transaction, b *fieldBatch) *types.Interruption {
	b.flush()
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
	}
	if len(b.form) > 0 {
		if stop, _, _ := tx.WriteRequestBody(b.form); stop != nil {
			return stop
		}
	}
	stop, _ := tx.ProcessRequestBody()
	return stop
}

// checkLaterPart is called while the body is on its way to the origin.
func (in *inspection) checkLaterPart(b *fieldBatch) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.noteUpload(b); in.blocksUpload() {
		return attackInBody{status: http.StatusForbidden}
	}
	tx := in.newTransaction()
	defer endTransaction(tx)
	if in.readHeaders(tx) == nil {
		inTurn(b.size, func() { checkFields(tx, b) })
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

// result is what is known at the end of the request.
func (in *inspection) result(tx types.Transaction) detectResult {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.found != nil && in.found.Blocked {
		return *in.found
	}
	if in.blocksUpload() {
		return in.uploadResult()
	}
	res := detectedResult(tx)
	if stop := tx.Interruption(); stop != nil {
		// A rule about the answer. The visitor has the answer, so nothing was blocked.
		res = blockedResult(tx, stop)
		res.Action, res.Blocked, res.Detected = "detected", false, true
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
