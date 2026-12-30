package main

// The two halves of the ingress controller together: what translate() writes is given to the
// real engine, and real requests go through it to small applications in this process.
//
// Each half has its own tests. These find what lies between them: a field one side spells
// differently, a default that is not the same, a value the engine refuses.

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const contractEngineDir = "../../dev/coraza"

func contractNeedsEngine(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(contractEngineDir, "routes.go")); err != nil {
		t.Skip("the engine (deployment/dev/coraza) is not here, so nothing can be checked against it")
	}
}

// ---- Names of the fields ----------------------------------------------------------------

// contractTypes reads the types of the engine from its source: it is a program, so its
// packages cannot be imported.
type contractTypes map[string]ast.Expr

func contractReadTypes(t *testing.T) contractTypes {
	t.Helper()
	//lint:ignore SA1019 one folder without build tags needs no package loader
	files, err := parser.ParseDir(token.NewFileSet(), contractEngineDir, func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := contractTypes{}
	for _, file := range files["main"].Files {
		for _, d := range file.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				for _, s := range g.Specs {
					if ts, ok := s.(*ast.TypeSpec); ok {
						out[ts.Name.Name] = ts.Type
					}
				}
			}
		}
	}
	return out
}

// differences lists what the engine would ignore or not be able to read in v.
func (c contractTypes) differences(v any, as ast.Expr, path string) []string {
	if v == nil {
		return nil
	}
	wrong := []string{fmt.Sprintf("%s: %T does not fit", path, v)}
	switch x := as.(type) {
	case *ast.StarExpr:
		return c.differences(v, x.X, path)
	case *ast.ArrayType:
		list, ok := v.([]any)
		if !ok {
			return wrong
		}
		var out []string
		for _, item := range list {
			out = append(out, c.differences(item, x.Elt, path+"[]")...)
		}
		return out
	case *ast.StructType:
		object, ok := v.(map[string]any)
		if !ok {
			return wrong
		}
		var out []string
		for name, value := range object {
			field := contractField(x, name)
			if field == nil {
				out = append(out, path+"."+name+": the engine does not know it")
				continue
			}
			out = append(out, c.differences(value, field, path+"."+name)...)
		}
		return out
	case *ast.Ident:
		fits := true
		switch x.Name {
		case "string":
			_, fits = v.(string)
		case "bool":
			_, fits = v.(bool)
		case "int", "int64":
			n, number := v.(float64)
			fits = number && n == float64(int64(n))
		default:
			if inner := c[x.Name]; inner != nil {
				return c.differences(v, inner, path)
			}
		}
		if !fits {
			return wrong
		}
	}
	return nil
}

func contractField(s *ast.StructType, name string) ast.Expr {
	for _, f := range s.Fields.List {
		if f.Tag == nil {
			continue
		}
		tag, _ := strconv.Unquote(f.Tag.Value)
		if have, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ","); have == name {
			return f.Type
		}
	}
	return nil
}

// contractFull fills every field, so that omitempty leaves none out.
func contractFull(typ reflect.Type) reflect.Value {
	v := reflect.New(typ).Elem()
	switch typ.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(typ.Elem()))
		v.Elem().Set(contractFull(typ.Elem()))
	case reflect.Slice:
		v = reflect.Append(v, contractFull(typ.Elem()))
	case reflect.Struct:
		for i := range typ.NumField() {
			if typ.Field(i).IsExported() {
				v.Field(i).Set(contractFull(typ.Field(i).Type))
			}
		}
	case reflect.String:
		v.SetString("x")
	case reflect.Int:
		v.SetInt(1)
	case reflect.Bool:
		v.SetBool(true)
	}
	return v
}

func contractJSON(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func contractCompare(t *testing.T, known contractTypes, v any, as string) {
	t.Helper()
	found := known.differences(contractJSON(t, v), &ast.Ident{Name: as}, as)
	slices.Sort(found)
	for _, d := range slices.Compact(found) {
		t.Error(d)
	}
}

// The engine reads its settings without complaining about names it does not know, so a
// misspelled protection would be missing without a word.
func TestContractFields(t *testing.T) {
	contractNeedsEngine(t)
	known := contractReadTypes(t)
	if known["site"] == nil || known["siteRoute"] == nil {
		t.Fatal("the types site and siteRoute are not in the engine any more")
	}
	contractCompare(t, known, contractFull(reflect.TypeFor[engineRoute]()).Interface(), "siteRoute")
	if d := known.differences(map[string]any{"path": 1.0, "pathh": "/"}, &ast.Ident{Name: "siteRoute"}, "r"); len(d) != 2 {
		t.Errorf("this check finds nothing: %v", d)
	}

	contractCompare(t, known, contractFull(reflect.TypeFor[engineStatus]()).Interface(), "statusReport") // the way back

	// Settings of a whole host, which the annotations write.
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "all", map[string]string{
		ownPrefix + "mode": "block", ownPrefix + "level": "strict", ownPrefix + "rate-limit": "5", ownPrefix + "conn-limit": "5",
		ownPrefix + "body-size": "5m", ownPrefix + "block-countries": "kp", ownPrefix + "tls-min": "1.3", nginxPrefix + "limit-rpm": "60",
	}, "a.test/=web")
	l.policy("a", "one", `{"health_check":{"eject_errors":false}}`, "all")
	contractCompare(t, known, siteOf(t, l.run(), "a.test"), "site")
}

// ---- Applications -------------------------------------------------------------------------

// contractSeen is what an application got; it answers with it.
type contractSeen struct {
	App, Method, URI, Host string
	Header                 http.Header
	Proto                  string
}

func contractApp(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-App", name)
		w.Header().Set("Server", "secret")
		w.Header().Set("Access-Control-Allow-Origin", "https://of-the-application.test")
		_ = json.NewEncoder(w).Encode(contractSeen{name, r.Method, r.RequestURI, r.Host, r.Header, r.Proto})
	})
}

// contractCalls is a gRPC application: Get answers once, Talk answers every message at once,
// anything else is not implemented.
func contractCalls(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/grpc")
		h.Set("Trailer", "Grpc-Status, Grpc-Message, X-App")
		w.WriteHeader(http.StatusOK)
		out := http.NewResponseController(w)
		status := "0"
		switch r.URL.Path {
		case "/shop.Cart/Get", "/shop.Cart/Talk":
			for {
				message, err := contractReadFrame(r.Body)
				if err != nil {
					break
				}
				_, _ = w.Write(contractFrame("re: " + message))
				_ = out.Flush()
			}
		default:
			status = "12"
		}
		h.Set("Grpc-Status", status)
		h.Set("X-App", name)
	})
}

// contractFrame is a message of gRPC with one text in its field 1.
func contractFrame(text string) []byte {
	message := append([]byte{0x0a, byte(len(text))}, text...)
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(message))), message...)
}

func contractReadFrame(r io.Reader) (string, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", err
	}
	message := make([]byte, binary.BigEndian.Uint32(head[1:]))
	if _, err := io.ReadFull(r, message); err != nil || len(message) < 2 {
		return "", io.ErrUnexpectedEOF
	}
	return string(message[2:]), nil
}

// contractServe starts an application. A certificate makes it one with HTTPS.
func contractServe(t *testing.T, h http.Handler, chain, key []byte) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = nil
	if chain == nil {
		s.Config.Protocols = new(http.Protocols)
		s.Config.Protocols.SetHTTP1(true)
		s.Config.Protocols.SetUnencryptedHTTP2(true)
		s.Start()
	} else {
		pair, err := tls.X509KeyPair(chain, key)
		if err != nil {
			t.Fatal(err)
		}
		s.TLS, s.EnableHTTP2 = &tls.Config{Certificates: []tls.Certificate{pair}}, true
		s.StartTLS()
	}
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	return s
}

// pods puts a Service with port 80 before a running application.
func (l *gwLab) pods(ns, name, appProtocol string, s *httptest.Server) {
	id := types.NamespacedName{Namespace: ns, Name: name}
	port := core.ServicePort{Name: "main", Port: 80}
	if appProtocol != "" {
		port.AppProtocol = &appProtocol
	}
	l.services[id] = &core.Service{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name}, Spec: core.ServiceSpec{Ports: []core.ServicePort{port}}}
	l.slices[id] = nil
	if s == nil {
		return // no pod is ready
	}
	at := s.Listener.Addr().(*net.TCPAddr)
	number, yes := int32(at.Port), true
	l.slices[id] = []*discovery.EndpointSlice{{
		AddressType: discovery.AddressTypeIPv4, Ports: []discovery.EndpointPort{{Name: &port.Name, Port: &number}},
		Endpoints: []discovery.Endpoint{{Addresses: []string{at.IP.String()}, Conditions: discovery.EndpointConditions{Ready: &yes}}},
	}}
}

// ---- The engine ----------------------------------------------------------------------------

type contractEngine struct {
	t                    *testing.T
	dir                  string
	plain, secure, admin string // addresses
	h1, h2               *http.Client
}

func contractBuild(t *testing.T) string {
	t.Helper()
	contractNeedsEngine(t)
	tool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not here, so the engine cannot be built")
	}
	binary := filepath.Join(t.TempDir(), "engine")
	build := exec.Command(tool, "build", "-o", binary, ".")
	build.Dir = contractEngineDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the engine does not build: %v\n%s", err, out)
	}
	return binary
}

const contractKey = "key-of-the-test-only-0123456789abcdef"

// contractFiles writes the folders as a pass of the controller does.
func contractFiles(t *testing.T, tr translation) (dir string, sites []byte) {
	t.Helper()
	dir = t.TempDir()
	sites, err := json.Marshal(append([]map[string]any{}, tr.sites...))
	if err != nil {
		t.Fatal(err)
	}
	own, err := selfSigned(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := withControlKey(nil, contractKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"data/" + settingsFileName: settings,
		"data/" + sitesFile:        []byte("[]"), "data/" + ingressFile: sites,
		"certs/" + defaultCertFolder + "/" + chainFile: own.chain, "certs/" + defaultCertFolder + "/" + keyFile: own.key,
	}
	for name, c := range tr.certs {
		files["certs/"+name+"/"+chainFile], files["certs/"+name+"/"+keyFile] = c.chain, c.key
	}
	for name, content := range files {
		if _, err := writeFile(filepath.Join(dir, name), content); err != nil {
			t.Fatal(err)
		}
	}
	return dir, sites
}

func contractEnv(dir string, more ...string) []string {
	rules, _ := filepath.Abs("../../local/waf") // the engine does not start without them
	return append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir,
		"SITES_JSON=" + filepath.Join(dir, "data", sitesFile), "CERTS_DIR=" + filepath.Join(dir, "certs"),
		"AERISH_RULES_DIR=" + rules, "ACME_WEBROOT=" + filepath.Join(dir, "acme"),
		"DRAIN_SECONDS=0", "SHUTDOWN_TIMEOUT_SECONDS=1",
	}, more...)
}

// contractValidate asks --validate, which knows no wildcard sites: they are the business of
// the controller alone. A single name takes their place.
func contractValidate(t *testing.T, binary, dir string, tr translation) (problems []string, warned map[string]string) {
	t.Helper()
	var sites []map[string]any
	for i, s := range tr.sites {
		one := map[string]any{}
		for k, v := range s {
			one[k] = v
		}
		if name := s["domain"].(string); strings.HasPrefix(name, anyHost) {
			one["domain"] = fmt.Sprintf("wildcard-%d.test", i)
		}
		sites = append(sites, one)
	}
	raw, err := json.Marshal(sites)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "validate.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "--validate", file, "--json")
	cmd.Env = contractEnv(dir)
	out, _ := cmd.Output() // the exit code says no more than the answer
	var v struct {
		OK     bool
		Errors []struct{ Domain, Error string }

		Warnings []struct{ Domain, Field, Message string }
	}
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("--validate says %q: %v", out, err)
	}
	for _, e := range v.Errors {
		problems = append(problems, e.Domain+": "+e.Error)
	}
	if v.OK != (len(problems) == 0) {
		t.Errorf("--validate: ok is %v with the problems %v", v.OK, problems)
	}
	warned = map[string]string{} // by domain
	for _, w := range v.Warnings {
		warned[w.Domain] += w.Field + ": " + w.Message + " "
	}
	return problems, warned
}

func contractPorts(t *testing.T, n int) []string {
	t.Helper()
	var out []string
	for range n {
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		out = append(out, port)
	}
	return out
}

func contractStart(t *testing.T, binary string, tr translation) *contractEngine {
	t.Helper()
	dir, sites := contractFiles(t, tr)
	ports := contractPorts(t, 3)
	var output bytes.Buffer
	cmd := exec.Command(binary)
	cmd.Env = contractEnv(dir, "INGRESS_SITES_JSON="+filepath.Join(dir, "data", ingressFile), "PORT="+ports[0], "TLS_PORT="+ports[1], "HEALTH_PORT="+ports[2])
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-ended
		if t.Failed() {
			t.Logf("the engine said:\n%s", output.String())
		}
	})
	e := &contractEngine{t: t, dir: dir, plain: "127.0.0.1:" + ports[0], secure: "127.0.0.1:" + ports[1], admin: "127.0.0.1:" + ports[2]}
	e.h1, e.h2 = e.client(false), e.client(true)
	sum := sha256.Sum256(sites)
	for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		select {
		case <-ended:
			t.Fatal("the engine stopped")
		default:
		}
		if status := e.status(); status != nil && status.Config.Ingress.SHA256 == hex.EncodeToString(sum[:]) {
			for _, problem := range status.Config.SiteErrors {
				t.Errorf("the engine refuses %s (serving %s): %s", problem.Domain, problem.Serving, problem.Error)
			}
			return e
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine is not ready after 40 s")
		}
	}
}

func (e *contractEngine) status() *engineStatus {
	client := http.Client{Timeout: 5 * time.Second}
	res, err := client.Get("http://" + e.admin + "/status")
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var out engineStatus
	if json.NewDecoder(res.Body).Decode(&out) != nil {
		return nil
	}
	return &out
}

// client sends everything to the engine, whatever the name in the address is.
func (e *contractEngine) client(http2 bool) *http.Client {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, Protocols: new(http.Protocols), MaxIdleConnsPerHost: 20}
	tr.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":443") {
			return dialer.DialContext(ctx, "tcp", e.secure)
		}
		return dialer.DialContext(ctx, "tcp", e.plain)
	}
	tr.Protocols.SetHTTP1(!http2)
	tr.Protocols.SetHTTP2(http2)
	tr.Protocols.SetUnencryptedHTTP2(http2)
	e.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type contractAnswer struct {
	status int
	header http.Header
	seen   contractSeen // empty when no application answered
}

// ask sends a request: "POST http://a.test/x", then headers as "name: value".
func (e *contractEngine) ask(t *testing.T, what string, headers ...string) contractAnswer {
	t.Helper()
	method, target, ok := strings.Cut(what, " ")
	if !ok {
		method, target = "GET", what
	}
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "*/*")
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		req.Header[name] = append(req.Header[name], value) // as written, also with "_"
	}
	res, err := e.h1.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	defer res.Body.Close()
	out := contractAnswer{status: res.StatusCode, header: res.Header}
	if res.Header.Get("Content-Type") == "application/json" {
		_ = json.NewDecoder(res.Body).Decode(&out.seen)
	}
	return out
}

// short is "app method uri" of an answered request, else the status with the Location.
func (a contractAnswer) short() string {
	if a.seen.App != "" {
		return a.seen.App + " " + a.seen.URI
	}
	return strings.TrimSpace(strconv.Itoa(a.status) + " " + a.header.Get("Location"))
}

func contractBasic(user, password string) string {
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// contractOwnAddress is an address of this machine that is not loopback, or "". The engine
// refuses to ask a sign-in service on loopback, and that must not be switched off for a test.
func contractOwnAddress() string {
	addresses, _ := net.InterfaceAddrs()
	for _, a := range addresses {
		ip, _, err := net.ParseCIDR(a.String())
		if err != nil || ip.To4() == nil || !ip.IsGlobalUnicast() {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
		if err != nil {
			continue
		}
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		ln.Close()
		if err == nil {
			c.Close()
			return ip.String()
		}
	}
	return ""
}

func contractSHA(password string) string {
	sum := sha1.Sum([]byte(password))
	return "{SHA}" + base64.StdEncoding.EncodeToString(sum[:])
}

// ---- Requests --------------------------------------------------------------------------------

const contractBcrypt = "$2y$05$HVwPKM2tfFpA.sQqgoLs0O07rxnEXQSwUSVJzZTd5E/0EkmkWk93G" // open sesame

// contractLab has the applications that all parts of the test use.
type contractLab struct {
	*gwLab
	signIn string // address of the sign-in service, "" when this machine has only loopback
}

func newContractLab(t *testing.T) *contractLab {
	l := &contractLab{gwLab: newGWLab(t, "")}
	for _, name := range []string{"web", "api", "v2"} {
		l.pods("a", name, "", contractServe(t, contractApp(name), nil, nil))
	}
	l.pods("a", "none", "", nil)
	if ln, err := net.Listen("tcp", "[::1]:0"); err == nil {
		six := httptest.NewUnstartedServer(contractApp("six"))
		six.Listener.Close()
		six.Listener = ln
		six.Start()
		t.Cleanup(six.Close)
		l.pods("a", "six", "", six)
		l.slices[types.NamespacedName{Namespace: "a", Name: "six"}][0].AddressType = discovery.AddressTypeIPv6
	}
	l.pods("b", "web", "", contractServe(t, contractApp("b-web"), nil, nil))
	chain, key := gwPair(t, "safe.internal")
	safe := contractServe(t, contractApp("safe"), chain, key)
	l.pods("a", "safe", "", safe)
	l.pods("a", "safe-other", "", safe)
	l.gateways.bundles[types.NamespacedName{Namespace: "a", Name: "ca"}] = &core.ConfigMap{Data: map[string]string{bundleKey: string(chain)}}
	l.pods("a", "calls", "", contractServe(t, contractCalls("calls"), nil, nil))
	calls := contractServe(t, contractCalls("calls-tls"), chain, key)
	l.pods("a", "calls-tls", "grpcs", calls)
	l.pods("a", "calls-secure", "https", calls)
	l.accessSecret("a", "staff", map[string]string{"auth": "ana:" + contractBcrypt + "\nbudi:" + contractSHA("s3cret") + "\n"})
	l.certificate("a", "cert", "tls.test", "*.tls.test", "calls.test", "both.test")
	if ip := contractOwnAddress(); ip != "" {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		s := &http.Server{Handler: http.HandlerFunc(contractSignIn)}
		go func() { _ = s.Serve(ln) }()
		t.Cleanup(func() { _ = s.Close() })
		l.signIn = "http://" + ln.Addr().String()
	}
	return l
}

// contractSignIn lets in who has the cookie session=good, as user "ana".
func contractSignIn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Heard", strings.Join([]string{r.Method, r.Header.Get("X-Team"), r.Header.Get("X-Other")}, " "))
	c, err := r.Cookie("session")
	switch {
	case err != nil:
		w.WriteHeader(http.StatusUnauthorized)
	case c.Value == "good":
		w.Header().Set("X-Auth-User", "ana")
		w.Header().Set("X-Forwarded-Email", "ana@a.test")
		w.Header().Set("X-Wanted", r.Header.Get("X-Original-Url"))
		w.Header().Set("Set-Cookie", "renewed=1")
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}

// contractPart is one subject: what it puts into the cluster, and what visitors then get.
type contractPart struct {
	name  string
	setup func(l *contractLab)
	check func(t *testing.T, e *contractEngine)
}

// add makes an Ingress with annotations of ingress-nginx, unless they have a prefix.
func (l *contractLab) add(name string, annotations []string, paths ...string) *networking.Ingress {
	full := map[string]string{}
	for i := 0; i < len(annotations); i += 2 {
		key := annotations[i]
		if !strings.Contains(key, "/") {
			key = nginxPrefix + key
		}
		full[key] = annotations[i+1]
	}
	return l.ingress("a", name, full, paths...)
}

// contractWant are pairs of a request (with headers after " | ") and its short answer.
func contractWant(t *testing.T, e *contractEngine, pairs ...string) {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		parts := strings.Split(pairs[i], " | ")
		if got := e.ask(t, parts[0], parts[1:]...).short(); got != pairs[i+1] {
			t.Errorf("%s: got %q, want %q", pairs[i], got, pairs[i+1])
		}
	}
}

func contractHeader(t *testing.T, what string, h http.Header, name, want string) {
	t.Helper()
	if got := strings.Join(h[http.CanonicalHeaderKey(name)], "; "); got != want {
		t.Errorf("%s: %s is %q, want %q", what, name, got, want)
	}
}

var contractParts = []contractPart{
	{"paths", func(l *contractLab) {
		l.add("plain", nil, "plain.test/=web", "plain.test/api=api", "=plain.test/api/exact=v2", "plain.test/none=none", "plain.test/gone=gone")
		l.add("rewrite", []string{"rewrite-target", "/$2"}, "rewrite.test/shop(/|$)(.*)=web", "rewrite.test/=api")
		l.add("prefix", []string{ownPrefix + "replace-prefix", "/v1"}, "prefix.test/api=api")
		l.add("wild", nil, "*.wild.test/=web")
		l.add("hall", nil, "halls.test/=web")
		l.add("admin", []string{"auth-type", "basic", "auth-secret", "staff"}, "halls.test/admin=web")
		l.add("admin-rewrite", []string{"auth-type", "basic", "auth-secret", "staff", "rewrite-target", "/$2"}, "halls.test/office(/|$)(.*)=web")
		l.add("alias", []string{"server-alias", "other.test"}, "named.test/=api")
		l.add("limits", []string{"whitelist-source-range", "10.99.0.0/16"}, "closed.test/=web")
		l.add("blocked", []string{"denylist-source-range", "127.0.0.0/8"}, "blocked.test/=web")
		l.add("slow", []string{ownPrefix + "response-timeout", "1"}, "slow.test/=web")
		l.add("attack", []string{ownPrefix + "mode", "block"}, "attack.test/=web")
		l.add("size", []string{"proxy-body-size", "1k"}, "size.test/=web")
		l.add("rate", []string{"limit-rpm", "3"}, "rate.test/=web")
		l.add("six", nil, "six.test/=six")
		l.add("snippet", []string{"configuration-snippet", "deny all;"}, "snippet.test/=web")
	}, func(t *testing.T, e *contractEngine) {
		contractWant(t, e,
			"http://plain.test/x?a=1", "web /x?a=1",
			"http://plain.test/api", "api /api",
			"http://plain.test/api/exact", "v2 /api/exact",
			"http://plain.test/api/exact/x", "api /api/exact/x",
			"http://plain.test/apix", "web /apix",
			"http://plain.test/none", "503",
			"http://plain.test/gone", "503",
			"http://rewrite.test/shop/a/b?q=1", "web /a/b?q=1",
			"http://rewrite.test/shop/a%20b%2Fc", "web /a%20b%2Fc",
			"http://rewrite.test/shop", "web /",
			"http://rewrite.test/other", "api /", // there is no group 2
			"http://prefix.test/api/users", "api /v1/users",
			"http://x.wild.test/", "web /",
			"http://wild.test/", "404",
			"http://y.x.wild.test/", "404", // one label for an Ingress
			"http://halls.test/admin", "401",
			"http://halls.test//admin", "401", // as in ingress-nginx, which merges slashes
			"http://halls.test//office/x", "401",
			"http://halls.test//office/x | "+contractBasic("budi", "s3cret"), "web /x",
			"http://other.test/", "api /",
			"http://closed.test/", "403",
			"http://blocked.test/", "403",
			"http://slow.test/slow", "504",
			"http://slow.test/", "web /",
			"http://attack.test/?id=1%27%20OR%20%271%27=%271", "403",
			"http://attack.test/?id=1", "web /?id=1",
			"http://snippet.test/", "503",
			"http://nobody.test/", "404",
		)
		for size, want := range map[int]int{1000: 200, 1100: 413} {
			res, err := e.h1.Post("http://size.test/", "text/plain", strings.NewReader(strings.Repeat("x", size)))
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			expect(t, fmt.Sprintf("a body of %d bytes", size), res.StatusCode, want)
		}
		contractWant(t, e, "http://rate.test/", "web /", "http://rate.test/", "web /", "http://rate.test/", "web /", "http://rate.test/", "429")
		if ln, err := net.Listen("tcp", "[::1]:0"); err == nil {
			ln.Close()
			contractWant(t, e, "http://six.test/", "six /")
		}
		if a := e.ask(t, "http://plain.test/"); a.seen.Host != "plain.test" {
			t.Errorf("the application was told the host %q", a.seen.Host)
		}
	}},

	{"https", func(l *contractLab) {
		l.add("tls", nil, "tls.test/=web").Spec.TLS = []networking.IngressTLS{{Hosts: []string{"tls.test"}, SecretName: "cert"}}
		l.add("tls-both", []string{"ssl-redirect", "false"}, "both.test/=web").Spec.TLS = []networking.IngressTLS{{Hosts: []string{"both.test"}, SecretName: "cert"}}
		l.add("to-tls", []string{"backend-protocol", "HTTPS"}, "to-tls.test/=safe")
		l.add("to-tls-checked", []string{"backend-protocol", "HTTPS", "proxy-ssl-verify", "on", "proxy-ssl-name", "safe.internal"}, "to-tls-checked.test/=safe")
	}, func(t *testing.T, e *contractEngine) {
		contractWant(t, e,
			"http://tls.test/x?a=1", "301 https://tls.test/x?a=1",
			"https://tls.test/x", "web /x",
			"http://both.test/x", "web /x",
			"https://both.test/x", "web /x",
			"http://to-tls.test/x", "safe /x",
			"http://to-tls-checked.test/x", "502", // its authority is not a public one
		)
		contractHeader(t, "HTTPS", e.ask(t, "https://tls.test/").seen.Header, "X-Forwarded-Proto", "https")
	}},

	{"basic sign-in", func(l *contractLab) {
		l.add("basic", []string{"auth-type", "basic", "auth-secret", "staff", "auth-realm", "Staff only"}, "basic.test/=web")
		l.add("basic-gone", []string{"auth-type", "basic", "auth-secret", "missing"}, "basic-gone.test/=web")
		l.accessSecret("a", "map", map[string]string{"cici": contractSHA("x")})
		l.add("basic-map", []string{ownPrefix + "auth-type", "basic", ownPrefix + "auth-secret", "map", ownPrefix + "auth-secret-type", "auth-map"}, "basic-map.test/=web")
	}, func(t *testing.T, e *contractEngine) {
		contractWant(t, e,
			"http://basic.test/ | "+contractBasic("ana", "open sesame"), "web /",
			"http://basic.test/ | "+contractBasic("budi", "s3cret"), "web /",
			"http://basic.test/ | "+contractBasic("budi", "open sesame"), "401",
			"http://basic.test/ | "+contractBasic("nobody", "s3cret"), "401",
			"http://basic.test/", "401",
			"http://basic-gone.test/ | "+contractBasic("ana", "open sesame"), "503",
			"http://basic-map.test/ | "+contractBasic("cici", "x"), "web /",
			"http://basic-map.test/", "401",
		)
		contractHeader(t, "401", e.ask(t, "http://basic.test/").header, "WWW-Authenticate", `Basic realm="Staff only", charset="UTF-8"`)
	}},

	{"external sign-in", func(l *contractLab) {
		if l.signIn == "" {
			return
		}
		ask := []string{"auth-url", l.signIn + "/check?for=$escaped_request_uri", "auth-response-headers", "X-Auth-User, X-Forwarded-Email,X-Wanted"}
		l.add("ext", append(slices.Clone(ask), "auth-signin", "https://login.test/start?app=web"), "ext.test/=web")
		l.add("ext-param", append(slices.Clone(ask), "auth-signin", "https://login.test/", "auth-signin-redirect-param", "next"), "ext-param.test/=web")
		l.add("ext-bare", append(slices.Clone(ask), "auth-method", "POST"), "ext-bare.test/=web")
		l.add("ext-any", append(slices.Clone(ask), "auth-type", "basic", "auth-secret", "staff", "satisfy", "any"), "ext-any.test/=web")
		l.add("ext-all", append(slices.Clone(ask), "auth-type", "basic", "auth-secret", "staff"), "ext-all.test/=web")
	}, func(t *testing.T, e *contractEngine) {
		if contractOwnAddress() == "" {
			t.Skip("this machine has only loopback addresses, and the engine asks no sign-in service there")
		}
		in, basic := " | Cookie: session=good", " | "+contractBasic("ana", "open sesame")
		contractWant(t, e,
			"http://ext.test/x?a=1&b=2", "302 https://login.test/start?app=web&rd=http%3A%2F%2Fext.test%2Fx%3Fa%3D1%26b%3D2",
			"http://ext-param.test/x", "302 https://login.test/?next=http%3A%2F%2Fext-param.test%2Fx",
			"http://ext.test/x"+in, "web /x",
			"http://ext.test/x | Cookie: session=bad", "403",
			"http://ext-bare.test/", "401",
			"http://ext-bare.test/"+in, "web /",
			"http://ext-any.test/", "401",
			"http://ext-any.test/"+in, "web /",
			"http://ext-any.test/"+basic, "web /",
			"http://ext-all.test/"+in, "401",
			"http://ext-all.test/"+basic, "401",
			"http://ext-all.test/"+in+basic, "web /",
		)
		a := e.ask(t, "http://ext.test/x?a=1", "Cookie: session=good", "X-Auth-User: admin", "X_Auth_User: admin", "X-Forwarded-Email: admin@a.test", "Connection: X-Auth-User")
		contractHeader(t, "identity", a.seen.Header, "X-Auth-User", "ana")
		contractHeader(t, "identity", a.seen.Header, "X-Forwarded-Email", "ana@a.test")
		contractHeader(t, "original address", a.seen.Header, "X-Wanted", "http://ext.test/x?a=1")
		contractHeader(t, "cookie of the service", a.header, "Set-Cookie", "renewed=1")
		//lint:ignore SA1008 a forged header is looked for as it would arrive
		if v := a.seen.Header["X_auth_user"]; v != nil || a.seen.Header["X_Auth_User"] != nil {
			t.Errorf("a forged X_Auth_User reached the application: %v", a.seen.Header)
		}
		// With the password the service is not asked, so nobody vouches for a user name.
		a = e.ask(t, "http://ext-any.test/", contractBasic("ana", "open sesame"), "X-Auth-User: admin")
		contractHeader(t, "identity after a password", a.seen.Header, "X-Auth-User", "")
	}},

	{"cors", func(l *contractLab) {
		l.add("cors", []string{"enable-cors", "true", "cors-allow-origin", "https://app.test, https://*.apps.test", "cors-expose-headers", "X-App"}, "cors.test/=web")
		l.add("cors-all", []string{"enable-cors", "true"}, "cors-all.test/=web")
		l.add("cors-own", []string{ownPrefix + "enable-cors", "true", ownPrefix + "cors-allow-origin", "https://app.test", ownPrefix + "cors-allow-methods", "GET",
			ownPrefix + "cors-allow-headers", "X-One", ownPrefix + "cors-max-age", "0", ownPrefix + "cors-allow-credentials", "false", "auth-type", "basic", "auth-secret", "staff"}, "cors-own.test/=web")
	}, func(t *testing.T, e *contractEngine) {
		ask := func(host, origin string) contractAnswer {
			return e.ask(t, "OPTIONS http://"+host+"/x", "Origin: "+origin, "Access-Control-Request-Method: PUT")
		}
		a := ask("cors.test", "https://app.test")
		expect(t, "preflight", a.short(), "204")
		contractHeader(t, "preflight", a.header, "Access-Control-Allow-Origin", "https://app.test")
		contractHeader(t, "preflight", a.header, "Access-Control-Allow-Credentials", "true")
		contractHeader(t, "preflight", a.header, "Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, PATCH, OPTIONS")
		contractHeader(t, "preflight", a.header, "Access-Control-Allow-Headers", "DNT,Keep-Alive,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization")
		contractHeader(t, "preflight", a.header, "Access-Control-Expose-Headers", "X-App")
		contractHeader(t, "preflight", a.header, "Access-Control-Max-Age", "1728000")
		contractHeader(t, "below a wildcard", ask("cors.test", "https://x.apps.test").header, "Access-Control-Allow-Origin", "https://x.apps.test")
		contractHeader(t, "two below", ask("cors.test", "https://y.x.apps.test").header, "Access-Control-Allow-Origin", "")
		contractHeader(t, "a stranger", ask("cors.test", "https://evil.test").header, "Access-Control-Allow-Origin", "")
		a = ask("cors-all.test", "https://evil.test")
		contractHeader(t, "everybody", a.header, "Access-Control-Allow-Origin", "*")
		contractHeader(t, "everybody", a.header, "Access-Control-Allow-Credentials", "")
		a = ask("cors-own.test", "https://app.test") // before the sign-in
		expect(t, "preflight with a sign-in", a.short(), "204")
		contractHeader(t, "own", a.header, "Access-Control-Allow-Methods", "GET")
		contractHeader(t, "own", a.header, "Access-Control-Allow-Headers", "X-One")
		contractHeader(t, "own", a.header, "Access-Control-Max-Age", "0")
		contractHeader(t, "own", a.header, "Access-Control-Allow-Credentials", "")
		a = e.ask(t, "http://cors.test/", "Origin: https://evil.test")
		contractHeader(t, "what the application says", a.header, "Access-Control-Allow-Origin", "")
	}},

	{"canary", func(l *contractLab) {
		l.add("main", []string{"rewrite-target", "/$1", "auth-type", "basic", "auth-secret", "staff"}, "canary.test/(.*)=web")
		l.add("next", []string{"canary", "true", "canary-by-header", "X-Canary", "canary-by-cookie", "canary", "canary-weight", "30"}, "canary.test/(.*)=v2")
		l.add("main-value", nil, "value.test/=web")
		l.add("next-value", []string{"canary", "true", "canary-by-header", "X-Region", "canary-by-header-value", "id"}, "value.test/=v2")
		l.add("main-pattern", nil, "pattern.test/=web")
		l.add("next-pattern", []string{"canary", "true", "canary-by-header", "X-Region", "canary-by-header-pattern", "id|my"}, "pattern.test/=v2")
		l.add("main-all", nil, "all.test/=web")
		l.add("next-all", []string{"canary", "true", "canary-weight", "100"}, "all.test/=v2")
	}, func(t *testing.T, e *contractEngine) {
		in := " | " + contractBasic("budi", "s3cret")
		contractWant(t, e,
			"http://canary.test/x | X-Canary: always", "401",
			"http://canary.test/x | X-Canary: always"+in, "v2 /x",
			"http://canary.test/x | X-Canary: never"+in, "web /x",
			"http://canary.test/x | Cookie: canary=always"+in, "v2 /x",
			"http://canary.test/x | Cookie: canary=never"+in, "web /x",
			"http://canary.test/x | X-Canary: never | Cookie: canary=always"+in, "web /x",
			"http://value.test/ | X-Region: id", "v2 /",
			"http://value.test/ | X-Region: always", "web /",
			"http://value.test/", "web /",
			"http://pattern.test/ | X-Region: asia-my-1", "v2 /",
			"http://pattern.test/ | X-Region: sg", "web /",
			"http://all.test/", "v2 /",
		)
		contractShare(t, e, "http://canary.test/", 30, contractBasic("budi", "s3cret"))
	}},

	{"sticky", func(l *contractLab) {
		l.add("kept", []string{"affinity", "cookie"}, "kept.test/=web")
		l.add("kept-next", []string{"canary", "true", "canary-weight", "50"}, "kept.test/=v2")
		l.apply(`
kind: HTTPRoute
metadata: {name: kept}
spec:
  parentRefs: [{name: gw}]
  hostnames: [kept-route.test]
  rules:
  - backendRefs: [{name: web, port: 80, weight: 1}, {name: v2, port: 80, weight: 1}]
    sessionPersistence: {type: Cookie}`)
	}, func(t *testing.T, e *contractEngine) {
		for _, address := range []string{"http://kept.test/", "http://kept-route.test/"} {
			met := map[string]bool{}
			for range 20 {
				first := e.ask(t, address)
				cookie, _, _ := strings.Cut(first.header.Get("Set-Cookie"), ";")
				if !strings.HasPrefix(cookie, "__aerish_srv=") {
					t.Fatalf("%s: no cookie in %v", address, first.header)
				}
				met[first.seen.App] = true
				for range 5 {
					if a := e.ask(t, address, "Cookie: "+cookie); a.seen.App != first.seen.App || a.header.Get("Set-Cookie") != "" {
						t.Fatalf("%s: from %s to %s, %v", address, first.seen.App, a.seen.App, a.header)
					}
				}
			}
			expect(t, address+": applications", len(met), 2)
		}
	}},

	{"policies", func(l *contractLab) {
		l.add("policy", nil, "policy.test/=web")
		l.apply(`
kind: WafPolicy
metadata: {name: strict}
spec:
  targetRefs: [{kind: Ingress, name: policy}]
  settings:
    mode: block
    path_rules: [{path: /admin, action: block, match: prefix}]
    security_headers: {}
  auth: {basic: {secretName: staff}}
  cors: {allowOrigins: ["https://app.test"], allowCredentials: true, maxAge: 60}
`)
		if l.signIn == "" {
			return
		}
		l.add("asked", nil, "asked.test/=web")
		l.add("asked-wild", []string{"auth-url", "http://$host/check"}, "*.asked.test/=web")
		l.apply(`
kind: WafPolicy
metadata: {name: asked}
spec:
  targetRefs: [{kind: Ingress, name: asked}]
  auth:
    satisfy: any
    basic: {secretName: staff}
    external:
      url: ` + l.signIn + `/check
      signin: https://login.test/
      signinRedirectParam: back
      method: POST
      requestHeaders: [Cookie, X-Team]
      responseHeaders: [X-Auth-User, X-Heard]
      alwaysSetCookie: true
      timeoutSeconds: 3
      tlsVerify: false
`)
	}, func(t *testing.T, e *contractEngine) {
		in := " | " + contractBasic("budi", "s3cret")
		contractWant(t, e,
			"http://policy.test/", "401",
			"http://policy.test/"+in, "web /",
			"http://policy.test/admin"+in, "403",
			"http://policy.test/?q=%3Cscript%3Ealert(1)%3C/script%3E"+in, "403",
		)
		a := e.ask(t, "OPTIONS http://policy.test/", "Origin: https://app.test", "Access-Control-Request-Method: GET")
		contractHeader(t, "preflight", a.header, "Access-Control-Max-Age", "60")
		contractHeader(t, "preflight", a.header, "Access-Control-Allow-Credentials", "true")
		if contractOwnAddress() == "" {
			return
		}
		contractWant(t, e,
			"http://asked.test/x", "302 https://login.test/?back=http%3A%2F%2Fasked.test%2Fx",
			"http://asked.test/x | Cookie: session=good", "web /x",
			"http://asked.test/x"+in, "web /x",
			"http://x.asked.test/", "503", // the visitor would choose the server that is asked
		)
		a = e.ask(t, "http://asked.test/x", "Cookie: session=good", "X-Team: one", "X-Other: two")
		contractHeader(t, "what the service heard", a.seen.Header, "X-Heard", "POST one")
	}},

	{"gateway", func(l *contractLab) {
		l.apply(contractGateways)
	}, func(t *testing.T, e *contractEngine) {
		contractWant(t, e,
			"http://route.test/", "web /",
			"https://route.test/", "404", // the listener is only for HTTP
			"https://safe.tls.test/", "web /",
			"http://safe.tls.test/", "404",
			"http://moved.tls.test/x?a=1", "301 https://moved.tls.test/x?a=1",
			"https://moved.tls.test/x", "web /x",

			"http://match.test/a", "web /a",
			"http://match.test/a | X-Version: 2", "v2 /a",
			"http://match.test/a?v=2", "v2 /a?v=2",
			"http://match.test/a?v=3&v=2", "web /a?v=3&v=2",
			"POST http://match.test/a", "api /a",
			"POST http://match.test/a | X-Version: 2", "api /a", // a method goes before headers
			"http://match.test/a/b | X-Version: 2", "web /a/b",
			"http://match.test/item/12", "api /item/12",
			"http://match.test/item/12x", "web /item/12x",
			"http://match.test/a | X-Region: asia-1", "api /a",
			"http://match.test/a | X-Region: asia-12", "web /a",

			"http://change.test/old/x?a=1", "web /new/x?a=1",
			"http://change.test/old", "web /new",
			"http://change.test/root/x", "web /x",
			"http://change.test/root", "web /",
			"http://change.test/full/x", "web /only",
			"http://change.test/regex/x", "web /cost$1",

			"http://to.test/host", "302 http://new.test/host",
			"http://to.test/port", "302 http://to.test:8443/port",
			"http://to.test/path/x?a=1", "308 http://to.test/other/x?a=1",
			"http://to.test/all", "303 https://to.test/end",

			"http://broken.test/missing", "500",
			"http://broken.test/foreign", "500",
			"http://broken.test/kind", "500",
			"http://broken.test/empty", "503",
			"http://broken.test/nothing", "500",
			"http://broken.test/mirror", "500",
			"http://broken.test/zero", "500",
			"http://broken.test/", "web /",

			"http://b.test/", "b-web /",
			"http://x.deep.test/", "web /",
			"http://z.y.x.deep.test/", "web /",
			"http://time.test/slow", "504",
			"http://tls-ok.test/", "safe /",
			"http://tls-name.test/", "502",
			"http://staff.test/", "401",
			"http://staff.test/ | "+contractBasic("budi", "s3cret"), "web /",
			"http://some.gw.test/", "web /",
			"http://empty.gw.test/", "404", // the closest listener has no route
		)
		contractShare(t, e, "http://share.test/", 25)

		a := e.ask(t, "http://change.test/headers", "X-Remove: x", "X-Set: visitor", "X_Set: visitor", "X-Add: visitor")
		contractHeader(t, "request", a.seen.Header, "X-Remove", "")
		contractHeader(t, "request", a.seen.Header, "X-Set", "route")
		contractHeader(t, "request", a.seen.Header, "X-Add", "visitor,route")
		contractHeader(t, "request to this Service", a.seen.Header, "X-Backend", "web")
		expect(t, "host of the application", a.seen.Host, "inside.test")
		contractHeader(t, "request", a.seen.Header, "X-Forwarded-Host", "change.test")
		contractHeader(t, "answer", a.header, "Server", "")
		contractHeader(t, "answer", a.header, "X-Answer", "route")

		a = e.ask(t, "OPTIONS http://change.test/cors", "Origin: https://x.y.app.test", "Access-Control-Request-Method: POST")
		contractHeader(t, "CORS", a.header, "Access-Control-Allow-Origin", "https://x.y.app.test")
		contractHeader(t, "CORS", a.header, "Access-Control-Allow-Methods", "GET, HEAD, POST")
		contractHeader(t, "CORS", a.header, "Access-Control-Allow-Headers", "Accept,Accept-Language,Content-Language")
		contractHeader(t, "CORS", a.header, "Access-Control-Max-Age", "5")
	}},

	{"grpc", func(l *contractLab) {
		l.add("calls", []string{"backend-protocol", "GRPC"}, "calls.test/=calls").Spec.TLS = []networking.IngressTLS{{Hosts: []string{"calls.test"}, SecretName: "cert"}}
		l.add("calls-tls", []string{"backend-protocol", "GRPCS", "ssl-redirect", "false"}, "calls-tls.test/=calls-tls")
		l.add("calls-said", nil, "calls-said.test/=calls-tls") // from appProtocol of the Service
		l.add("calls-main", []string{"backend-protocol", "GRPC"}, "calls-canary.test/=calls")
		l.add("calls-next", []string{"canary", "true", "backend-protocol", "GRPCS", "canary-by-header", "X-Canary"}, "calls-canary.test/=calls-tls")
		l.add("calls-auth", []string{"backend-protocol", "GRPC", "auth-type", "basic", "auth-secret", "staff"}, "calls-auth.test/=calls")
		l.add("calls-list", []string{"backend-protocol", "GRPC", "whitelist-source-range", "10.99.0.0/16"}, "calls-list.test/=calls")
		l.add("calls-block", []string{"backend-protocol", "GRPC", ownPrefix + "mode", "block"}, "calls-block.test/=calls")
	}, func(t *testing.T, e *contractEngine) {
		for call, want := range map[string]string{
			"https://calls.test/shop.Cart/Get":                          "re: hello calls 0",
			"http://calls.test/shop.Cart/Get":                           "9", // to HTTPS
			"http://calls-tls.test/shop.Cart/Get":                       "re: hello calls-tls 0",
			"http://calls-said.test/shop.Cart/Get":                      "re: hello calls-tls 0",
			"http://calls-canary.test/shop.Cart/Get":                    "re: hello calls 0",
			"http://calls-canary.test/shop.Cart/Get | X-Canary: always": "re: hello calls-tls 0",
			"http://calls-block.test/shop.Cart/Get":                     "re: hello calls 0",
			"http://grpc.test/shop.Cart/Get":                            "re: hello calls 0",
			"http://grpc.test/shop.Cart/Other":                          "calls 12",
			"http://grpc.test/shop.Pay/Get":                             "12", // no rule
			// A reference that leads nowhere is UNAVAILABLE here, not a 500 as for an HTTPRoute.
			"http://grpc.test/shop.Lost/Get":                                            "14",
			"http://grpc.test/shop.Lost/Kind":                                           "14",
			"http://grpc.test/shop.Lost/Nothing":                                        "14",
			"http://calls-auth.test/shop.Cart/Get":                                      "16",
			"http://calls-auth.test/shop.Cart/Get | " + contractBasic("budi", "s3cret"): "re: hello calls 0",
			"http://calls-list.test/shop.Cart/Get":                                      "7",
			"http://grpc.test/shop.Down/Get":                                            "14",
			"http://grpc.test/any.Thing/List":                                           "calls-tls 12",
			"http://grpc.test/shop.Pay/Get | X-Tenant: b":                               "calls 12",
			"https://grpc.tls.test/shop.Cart/Get":                                       "re: hello calls 0",
			"http://grpc.tls.test/shop.Cart/Get":                                        "re: hello calls 0", // the listener for every name
		} {
			parts := strings.Split(call, " | ")
			if got := e.call(t, parts[0], "hello", parts[1:]...); got != want {
				t.Errorf("%s: got %q, want %q", call, got, want)
			}
		}
		if got := e.call(t, "http://calls-block.test/shop.Cart/Get", "1' OR '1'='1' UNION SELECT password FROM users --"); got != "7" {
			t.Errorf("an attack in a message: got %q, want 7", got)
		}
		for _, at := range []string{"https://calls.test", "http://calls-tls.test", "http://grpc.test", "https://grpc.tls.test"} {
			e.talk(t, at+"/shop.Cart/Talk")
		}
	}},
}

const contractGateways = `
kind: Gateway
metadata: {name: gw}
spec:
  gatewayClassName: aerish
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
  - {name: https, port: 443, protocol: HTTPS, hostname: "*.tls.test", tls: {certificateRefs: [{name: cert}]}}
---
kind: Gateway
metadata: {name: staff}
spec:
  gatewayClassName: aerish
  listeners:
  - {name: staff, port: 80, protocol: HTTP, hostname: "*.staff.test"}
  - {name: top, port: 80, protocol: HTTP, hostname: staff.test}
---
kind: Gateway
metadata: {name: names}
spec:
  gatewayClassName: aerish
  listeners:
  - {name: all, port: 80, protocol: HTTP, hostname: "*.gw.test"}
  - {name: empty, port: 80, protocol: HTTP, hostname: empty.gw.test}
---
kind: HTTPRoute
metadata: {name: names}
spec:
  parentRefs: [{name: names, sectionName: all}]
  rules: [{backendRefs: [{name: web, port: 80}]}]
---
kind: WafPolicy
metadata: {name: staff}
spec:
  targetRefs: [{kind: Gateway, name: staff}]
  auth: {basic: {secretName: staff}}
---
kind: HTTPRoute
metadata: {name: staff}
spec:
  parentRefs: [{name: staff}]
  hostnames: [staff.test, "*.staff.test"]
  rules: [{backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: plain}
spec:
  parentRefs: [{name: gw, sectionName: http}]
  hostnames: [route.test, "*.deep.test"]
  rules: [{backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: safe}
spec:
  parentRefs: [{name: gw, sectionName: https}]
  hostnames: [safe.tls.test, moved.tls.test]
  rules: [{backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: moved}
spec:
  parentRefs: [{name: gw, sectionName: http}]
  hostnames: [moved.tls.test]
  rules: [{filters: [{type: RequestRedirect, requestRedirect: {scheme: https, statusCode: 301}}]}]
---
kind: HTTPRoute
metadata: {name: match}
spec:
  parentRefs: [{name: gw}]
  hostnames: [match.test]
  rules:
  - backendRefs: [{name: web, port: 80}]
  - matches:
    - {path: {type: Exact, value: /a}, headers: [{name: X-Version, value: "2"}, {name: x-version, value: "3"}]}
    - {path: {type: Exact, value: /a}, queryParams: [{name: v, value: "2"}]}
    backendRefs: [{name: v2, port: 80}]
  - matches:
    - {path: {type: Exact, value: /a}, method: POST}
    - {path: {type: Exact, value: /a}, headers: [{name: X-Region, type: RegularExpression, value: "asia-[0-9]"}]}
    - {path: {type: RegularExpression, value: "/item/[0-9]+"}}
    backendRefs: [{name: api, port: 80}]
---
kind: HTTPRoute
metadata: {name: change}
spec:
  parentRefs: [{name: gw}]
  hostnames: [change.test]
  rules:
  - matches: [{path: {value: /old}}]
    filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: /new}}}]
    backendRefs: [{name: web, port: 80}]
  - matches: [{path: {value: /root}}]
    filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: /}}}]
    backendRefs: [{name: web, port: 80}]
  - matches: [{path: {value: /full}}]
    filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: /only}}}]
    backendRefs: [{name: web, port: 80}]
  - matches: [{path: {type: RegularExpression, value: "/regex/.*"}}]
    filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: /cost$1}}}]
    backendRefs: [{name: web, port: 80}]
  - matches: [{path: {value: /headers}}]
    filters:
    - type: RequestHeaderModifier
      requestHeaderModifier: {set: [{name: X-Set, value: route}], add: [{name: X-Add, value: route}], remove: [X-Remove]}
    - type: ResponseHeaderModifier
      responseHeaderModifier: {set: [{name: X-Answer, value: route}], remove: [Server]}
    - {type: URLRewrite, urlRewrite: {hostname: inside.test}}
    backendRefs:
    - name: web
      port: 80
      filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-Backend, value: web}]}}]
  - matches: [{path: {value: /cors}}]
    filters: [{type: CORS, cors: {allowOrigins: ["https://*.app.test"]}}]
    backendRefs: [{name: web, port: 80}]
---
kind: HTTPRoute
metadata: {name: to}
spec:
  parentRefs: [{name: gw}]
  hostnames: [to.test]
  rules:
  - matches: [{path: {value: /host}}]
    filters: [{type: RequestRedirect, requestRedirect: {hostname: new.test}}]
  - matches: [{path: {value: /port}}]
    filters: [{type: RequestRedirect, requestRedirect: {port: 8443}}]
  - matches: [{path: {value: /path}}]
    filters: [{type: RequestRedirect, requestRedirect: {statusCode: 308, path: {type: ReplacePrefixMatch, replacePrefixMatch: /other}}}]
  - matches: [{path: {value: /all}}]
    filters: [{type: RequestRedirect, requestRedirect: {scheme: https, statusCode: 303, path: {type: ReplaceFullPath, replaceFullPath: /end}}}]
---
kind: HTTPRoute
metadata: {name: broken}
spec:
  parentRefs: [{name: gw}]
  hostnames: [broken.test]
  rules:
  - backendRefs: [{name: web, port: 80}]
  - {matches: [{path: {value: /missing}}], backendRefs: [{name: gone, port: 80}]}
  - {matches: [{path: {value: /foreign}}], backendRefs: [{name: web, namespace: b, port: 80}]}
  - {matches: [{path: {value: /kind}}], backendRefs: [{name: web, kind: Bucket, group: s3.test, port: 80}]}
  - {matches: [{path: {value: /empty}}], backendRefs: [{name: none, port: 80}]}
  - {matches: [{path: {value: /nothing}}]}
  - matches: [{path: {value: /mirror}}]
    filters: [{type: RequestMirror, requestMirror: {backendRef: {name: api, port: 80}}}]
    backendRefs: [{name: web, port: 80}]
  - {matches: [{path: {value: /zero}}], backendRefs: [{name: web, port: 80, weight: 0}]}
---
kind: HTTPRoute
metadata: {name: share}
spec:
  parentRefs: [{name: gw}]
  hostnames: [share.test]
  rules: [{backendRefs: [{name: web, port: 80, weight: 3}, {name: v2, port: 80}, {name: api, port: 80, weight: 0}]}]
---
kind: HTTPRoute
metadata: {name: web, namespace: b}
spec:
  parentRefs: [{name: gw, namespace: a}]
  hostnames: [b.test]
  rules: [{backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: time}
spec:
  parentRefs: [{name: gw}]
  hostnames: [time.test]
  rules: [{timeouts: {request: 700ms}, backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: tls-ok}
spec:
  parentRefs: [{name: gw}]
  hostnames: [tls-ok.test]
  rules: [{backendRefs: [{name: safe, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: tls-name}
spec:
  parentRefs: [{name: gw}]
  hostnames: [tls-name.test]
  rules: [{backendRefs: [{name: safe-other, port: 80}]}]
---
kind: BackendTLSPolicy
metadata: {name: safe}
spec:
  targetRefs: [{group: "", kind: Service, name: safe}]
  validation: {hostname: safe.internal, caCertificateRefs: [{group: "", kind: ConfigMap, name: ca}]}
---
kind: BackendTLSPolicy
metadata: {name: safe-other}
spec:
  targetRefs: [{group: "", kind: Service, name: safe-other}]
  validation: {hostname: other.internal, caCertificateRefs: [{group: "", kind: ConfigMap, name: ca}]}
---
kind: GRPCRoute
metadata: {name: calls}
spec:
  parentRefs: [{name: gw}]
  hostnames: [grpc.test, grpc.tls.test]
  rules:
  - {matches: [{method: {service: shop.Cart}}], backendRefs: [{name: calls, port: 80}]}
  - {matches: [{method: {service: shop.Down, method: Get}}], backendRefs: [{name: none, port: 80}]}
  - {matches: [{method: {service: shop.Lost, method: Get}}], backendRefs: [{name: gone, port: 80}]}
  - {matches: [{method: {service: shop.Lost, method: Kind}}], backendRefs: [{name: calls, kind: Bucket, group: s3.test, port: 80}]}
  - {matches: [{method: {service: shop.Lost, method: Nothing}}]}
  - {matches: [{headers: [{name: X-Tenant, value: b}]}], backendRefs: [{name: calls, port: 80}]}
  - {matches: [{method: {type: RegularExpression, service: "any\\..*", method: "List|Find"}}], backendRefs: [{name: calls-secure, port: 80}]}
`

// contractShare checks that about percent of the visitors get the application v2.
func contractShare(t *testing.T, e *contractEngine, address string, percent int, headers ...string) {
	t.Helper()
	const all = 400
	got := 0
	for range all {
		if e.ask(t, address, headers...).seen.App == "v2" {
			got++
		}
	}
	// Five standard deviations: once in two million runs.
	if want := all * percent / 100; got < want-46 || got > want+46 {
		t.Errorf("%s: v2 got %d of %d requests, want about %d", address, got, all, want)
	}
}

func (e *contractEngine) callRequest(t *testing.T, address string, body io.Reader, headers ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("POST", address, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.84.0")
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		req.Header.Set(name, value)
	}
	res, err := e.h2.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", address, err)
	}
	return res
}

// call sends one message and returns the answer, the application and the status. The status
// can be a header when there is no message.
func (e *contractEngine) call(t *testing.T, address, message string, headers ...string) string {
	t.Helper()
	res := e.callRequest(t, address, bytes.NewReader(contractFrame(message)), headers...)
	defer res.Body.Close()
	var out []string
	for {
		answer, err := contractReadFrame(res.Body)
		if err != nil {
			break
		}
		out = append(out, answer)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	for _, name := range []string{"X-App", "Grpc-Status"} {
		if v := res.Header.Get(name) + res.Trailer.Get(name); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, " ")
}

// talk sends a message only after the answer to the one before, which works only when both
// directions flow at once.
func (e *contractEngine) talk(t *testing.T, address string) {
	t.Helper()
	body, w := io.Pipe()
	go func() { _, _ = w.Write(contractFrame("one")) }()
	res := e.callRequest(t, address, body)
	defer res.Body.Close()
	for _, message := range []string{"one", "two", "three"} {
		if message != "one" {
			if _, err := w.Write(contractFrame(message)); err != nil {
				t.Fatalf("%s: %v", address, err)
			}
		}
		if got, err := contractReadFrame(res.Body); got != "re: "+message {
			t.Fatalf("%s: got %q (%v) for %q", address, got, err, message)
		}
	}
	_ = w.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	contractHeader(t, address, res.Trailer, "Grpc-Status", "0")
}

func TestContractWithEngine(t *testing.T) {
	binary := contractBuild(t)
	l := newContractLab(t)
	for _, p := range contractParts {
		p.setup(l)
	}
	tr := l.run()
	if t.Failed() {
		return
	}
	problems, _ := contractValidate(t, binary, t.TempDir(), tr)
	for _, problem := range problems {
		t.Errorf("--validate: %s", problem)
	}
	known := contractReadTypes(t)
	for _, s := range tr.sites {
		contractCompare(t, known, s, "site")
	}
	e := contractStart(t, binary, tr)
	for _, p := range contractParts {
		t.Run(p.name, func(t *testing.T) { p.check(t, e) })
	}
	t.Run("reload", func(t *testing.T) { e.reload(t, tr) })
}

// reload is what a pass does after a change in the cluster.
func (e *contractEngine) reload(t *testing.T, tr translation) {
	load := func(sites []map[string]any) {
		t.Helper()
		content, err := json.Marshal(sites)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writeFile(filepath.Join(e.dir, "data", ingressFile), content); err != nil {
			t.Fatal(err)
		}
		status, err := newEngineClient("http://"+e.admin, contractKey).ask(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		expect(t, "list in use", status.Config.Ingress.SHA256, hex.EncodeToString(sum[:]))
		expect(t, "refused", status.Config.SiteErrors, []engineSiteError{})
	}
	if _, err := newEngineClient("http://"+e.admin, "another key").ask(t.Context(), true); err == nil {
		t.Error("the engine takes commands with a wrong key")
	}
	load([]map[string]any{siteOf(t, tr, "plain.test")})
	contractWant(t, e, "http://plain.test/x", "web /x", "http://basic.test/", "404")

	// The owner took away every path. The engine must not go on with those from before.
	l := newLab()
	l.ingress("a", "plain", nil, "plain.test/=web").Spec.Rules[0].HTTP = nil
	load(l.run().sites)
	contractWant(t, e, "http://plain.test/x", "404")
}

// contractOdd are rules an owner may write, and the API server takes, that the engine cannot
// do. A rule it cannot do must not reach it: one error makes it refuse the whole host, with
// the paths of all other owners.
var contractOdd = map[string]string{
	"forwarded header":     `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-Forwarded-Proto, value: https}]}}]`,
	"request id":           `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {remove: [X-Request-Id]}}]`,
	"connection header":    `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Connection, value: close}]}}]`,
	"accept-encoding":      `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Accept-Encoding, value: gzip}]}}]`,
	"content-encoding":     `filters: [{type: ResponseHeaderModifier, responseHeaderModifier: {remove: [Content-Encoding]}}]`,
	"content-length":       `filters: [{type: ResponseHeaderModifier, responseHeaderModifier: {set: [{name: Content-Length, value: "1"}]}}]`,
	"our header":           `filters: [{type: ResponseHeaderModifier, responseHeaderModifier: {remove: [X-Aerish-WAF]}}]`,
	"line break":           `filters: [{type: ResponseHeaderModifier, responseHeaderModifier: {set: [{name: X-A, value: "a\r\nX-B: b"}]}}]`,
	"host in the answer":   `filters: [{type: ResponseHeaderModifier, responseHeaderModifier: {set: [{name: Host, value: a.test}]}}]`,
	"strange host":         `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Host, value: "a b"}]}}]`,
	"half an address":      `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Host, value: "[::1"}]}}]`,
	"host with a port":     `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Host, value: "a.test:8080"}]}}]`,
	"empty host":           `filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Host, value: ""}]}}]`,
	"backend header":       `{BACKEND: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-Real-IP, value: "1"}]}}]}`,
	"question mark":        `filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: "/a?b=1"}}}]`,
	"hash":                 `filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: "/a#b"}}}]`,
	"dots":                 `filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: "/a/../b"}}}]`,
	"broken escape":        `filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: "/a%zz"}}}]`,
	"prefix with question": `filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: "/a?b"}}}]`,
	"prefix with dots":     `filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: "/.."}}}]`,
	"redirect with dots":   `filters: [{type: RequestRedirect, requestRedirect: {path: {type: ReplaceFullPath, replaceFullPath: "/../b"}}}]`,
	"redirect prefix":      `filters: [{type: RequestRedirect, requestRedirect: {path: {type: ReplacePrefixMatch, replacePrefixMatch: "/a?b"}}}]`,
	"redirect host":        `filters: [{type: RequestRedirect, requestRedirect: {hostname: "*.a.test"}}]`,
	"header name":          `matches: [{path: {value: /odd}, headers: [{name: "a b", value: x}]}]`,
	"parameter name":       `matches: [{path: {value: /odd}, queryParams: [{name: "", value: x}]}]`,
	"group in a pattern":   `matches: [{path: {value: /odd}, headers: [{name: a, type: RegularExpression, value: "a)|(b"}]}]`,
	"long pattern":         `matches: [{path: {value: /odd}, headers: [{name: a, type: RegularExpression, value: "(a{1000}){2}"}]}]`,
	"long path pattern":    `matches: [{path: {type: RegularExpression, value: "/(a{500}){2}"}}]`,
	"cors nonsense":        `filters: [{type: CORS, cors: {allowOrigins: ["x"], allowMethods: ["a b"], allowHeaders: ["c d"], maxAge: -5}}]`,
}

func TestContractOddRules(t *testing.T) {
	binary := contractBuild(t)
	l := newGWLab(t, `
kind: Gateway
metadata: {name: gw}
spec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP}]}`)
	names := map[string]string{}
	for what, rule := range contractOdd {
		host := strings.ReplaceAll(what, " ", "-") + ".test"
		names[host] = what
		backend := ", backendRefs: [{name: web, port: 80}]"
		if more, ok := strings.CutPrefix(rule, "{BACKEND: "); ok {
			rule, backend = "name: x", ", backendRefs: [{name: web, port: 80, filters: "+strings.TrimSuffix(more, "}")+"}]"
		}
		if strings.Contains(rule, "RequestRedirect") {
			backend = ""
		}
		if !strings.Contains(rule, "matches") {
			rule = "matches: [{path: {value: /odd}}], " + rule
		}
		l.apply(fmt.Sprintf(`
kind: HTTPRoute
metadata: {name: %s}
spec:
  parentRefs: [{name: gw}]
  hostnames: [%s]
  rules: [{backendRefs: [{name: web, port: 80}]}, {%s%s}]`, strings.TrimSuffix(host, ".test"), host, rule, backend))
	}
	for i, path := range []string{"/a?b", "/a#b", "/../b", "/a%zz", "/a b", "a", "", "/$9", "/${1", "//x"} {
		l.ingress("a", fmt.Sprintf("replace-%d", i), map[string]string{ownPrefix + "replace-prefix": path}, fmt.Sprintf("replace-%d.test/a=web", i))
		l.ingress("a", fmt.Sprintf("rewrite-%d", i), map[string]string{ownPrefix + "rewrite-target": path}, fmt.Sprintf("rewrite-%d.test/a=web", i), fmt.Sprintf("=rewrite-%d.test/b.c=web", i))
	}
	for i, path := range []string{"/a(", "/a?b", "/a b", "/../a", "/a%zz", "/(?i)a", "/a|b", "/$", "/^", "/[", "/a\\", "/\\d+", "/a\\ "} {
		l.ingress("a", fmt.Sprintf("path-%d", i), nil, fmt.Sprintf("path-%d.test%s=web", i, path))
		l.ingress("a", fmt.Sprintf("regex-%d", i), map[string]string{ownPrefix + "use-regex": "true"}, fmt.Sprintf("regex-%d.test%s=web", i, path))
		l.ingress("a", fmt.Sprintf("regex-rewrite-%d", i), map[string]string{ownPrefix + "rewrite-target": "/$1"}, fmt.Sprintf("regex-rewrite-%d.test%s=web", i, path))
	}
	// Without any path the engine would keep what the host had before.
	l.ingress("a", "no-path", nil, "no-path.test/=web").Spec.Rules[0].HTTP = nil
	tr := l.run()
	problems, _ := contractValidate(t, binary, t.TempDir(), tr)
	for _, problem := range problems {
		t.Errorf("a whole host is refused: %s", problem)
	}
}

// Both sides judge addresses, password forms and origins: the controller to tell the owner,
// the engine to stay closed. What the engine cannot use, the owner must have heard of.
func TestContractSameJudgement(t *testing.T) {
	binary := contractBuild(t)
	l := newLab().service("a", "web", "10.0.0.1")
	about := map[string]string{} // host -> what is tried there
	try := func(what string, annotations ...string) {
		name := fmt.Sprintf("n%d", len(about))
		about[name+".test"] = what
		full := map[string]string{}
		for i := 0; i < len(annotations); i += 2 {
			full[nginxPrefix+annotations[i]] = annotations[i+1]
		}
		l.ingress("a", name, full, name+".test/=web")
	}
	variables := []string{"scheme", "pass_access_scheme", "host", "http_host", "request_uri", "escaped_request_uri", "request_method", "remote_addr", "http_x_team", "http_cookie", "uri", "{host}", ""}
	for _, v := range variables {
		for _, form := range []string{"$V", "$V://auth.test/", "http://$V", "http://$V/", "http://$V:8080/x", "http://x.$V/", "http://auth.test$V", "http://auth.test/$V", "http://auth.test/a$V/b",
			"http://auth.test/?$V", "http://auth.test/?a=$V&b=1", "http://auth.test?a=$V", "/start$V", "/start?a=$V"} {
			address := strings.Replace(form, "V", v, 1)
			try("auth-url "+address, "auth-url", address)
			try("auth-signin "+address, "auth-url", "http://auth.test/", "auth-signin", address)
		}
	}
	for _, address := range []string{"http://auth.test/a b", "http://auth.test/#x", "https://auth.test/#x", "http://a:b@auth.test/", "//auth.test/", "http:///x", "http://auth.test/%zz", "http://[fd00::1]/", "http://auth.test:99999/", "http://auth.test:/", "HTTP://auth.test/", `http://auth.test/\x`, "http://auth.test/\u00e9"} {
		try("auth-url "+address, "auth-url", address)
		try("auth-signin "+address, "auth-url", "http://auth.test/", "auth-signin", address)
	}
	for _, name := range []string{"Host", "X_Aerish_Id", "X-Client-Cert-Verify", "Proxy-Authorization", "TE", "X-Forwarded-User", "Set-Cookie", "a b", "X.Y", "Content_Length", "Forwarded"} {
		try("auth-response-headers "+name, "auth-url", "http://auth.test/", "auth-response-headers", name)
	}
	for _, method := range []string{"get", "TRACE", "CONNECT", "a b", "PURGE"} {
		try("auth-method "+method, "auth-url", "http://auth.test/", "auth-method", method)
	}
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	crypt := func(n int) string { return strings.Repeat(".", n) }
	for i, hash := range []string{
		contractBcrypt, strings.Replace(contractBcrypt, "$05$", "$03$", 1), strings.Replace(contractBcrypt, "$05$", "$14$", 1), strings.Replace(contractBcrypt, "$05$", "$15$", 1), strings.Replace(contractBcrypt, "$2y$", "$2x$", 1), contractBcrypt[:59],
		"{SHA}" + b64(20), "{SHA}" + b64(19), "{SHA}" + b64(21), "{SSHA}" + b64(20), "{SSHA}" + b64(21), "{SSHA}" + b64(24), "{SSHA}" + b64(36), "{SSHA}" + b64(28) + "=", "{sha}" + b64(20), "{PLAIN}x", "abJnggxhB/yWI",
		"$1$$" + crypt(22), "$apr1$12345678$" + crypt(22), "$apr1$123456789$" + crypt(22), "$apr1$x$" + crypt(21),
		"$5$x$" + crypt(43), "$5$rounds=10$x$" + crypt(43), "$5$rounds=1000000$x$" + crypt(43), "$5$rounds=1000001$x$" + crypt(43), "$5$rounds=$x$" + crypt(43), "$5$" + strings.Repeat("x", 17) + "$" + crypt(43),
		"$6$x$" + crypt(86), "$6$x$" + crypt(43), "$6$rounds=0$x$" + crypt(86), "$6$rounds=0001$x$" + crypt(86),
	} {
		secret := fmt.Sprintf("s%d", i)
		l.accessSecret("a", secret, map[string]string{"auth": "good:" + contractBcrypt + "\nana:" + hash})
		try("hash "+hash, "auth-type", "basic", "auth-secret", secret)
	}
	for _, origin := range []string{"https://a.test", "a.test", "https://*.a.test", "https://**.a.test", "https://*", "*", "null", "https://a.test:8443", "https://a.test:0", "https://a.test:65535", "https://a.test:65536", "https://a.test:99999", "https://a.test/", "https://a..test", "https://a_b.test",
		"https://-a.test", "https://a-.test", "https://[::1]", "HTTPS://A.TEST", "https://*.*.test", "https://a*.test", "chrome-extension://abc", "https://", "https://.a.test"} {
		try("origin "+origin, "enable-cors", "true", "cors-allow-credentials", "false", "cors-allow-origin", origin)
	}
	for _, name := range []string{"a b", "x/y", "*", "X:Y"} {
		try("cors names "+name, "enable-cors", "true", "cors-allow-credentials", "false", "cors-allow-headers", name, "cors-allow-methods", name, "cors-expose-headers", name)
	}

	tr := l.run()
	told := map[string]bool{}
	for _, n := range tr.notes {
		told[n.about.GetName()+".test"] = true
	}
	problems, warned := contractValidate(t, binary, t.TempDir(), tr)
	for _, problem := range problems {
		t.Errorf("a whole host is refused: %s", problem)
	}
	usable := 0
	for host, what := range about {
		if warned[host] != "" && !told[host] {
			t.Errorf("%s: the engine cannot use it and the owner was not told: %s", what, warned[host])
		}
		if warned[host] == "" {
			usable++
		}
	}
	if usable < len(about)/10 || usable > len(about)*9/10 {
		t.Errorf("%d of %d are usable, so this test compares nothing", usable, len(about))
	}
}
