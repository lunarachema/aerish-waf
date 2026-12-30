// Measures what a proxy costs: the highest rate, processor time and memory for each request,
// and the delay that it adds. Started by tests/bench/run.sh for the engine; with --against
// it measures any other proxy with the same requests.
//
// Two measurements for each kind of request:
//   - as fast as possible: each connection sends the next request as soon as it has the
//     answer. Requests per core = requests / processor seconds of the proxy.
//   - at a fixed rate, the same for all, 30% of what the slowest one can do: requests start
//     at their time whether or not the others are finished, and waiting for a free
//     connection counts. So a pause of the proxy delays everybody who would have come in
//     that time, as with real visitors (no "coordinated omission").
//
// The added delay is the difference to the same requests sent directly to the application.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	variants = 16 // different requests of each kind, so that nothing is measured from a cache
	fraction = 0.3
	patience = 20 * time.Second // for one answer
)

// target is a proxy, or the application itself.
type target struct {
	name string
	url  *url.URL
	pids []int // its processes; none = processor time and memory are unknown
}

// kind is one row of the table.
type kind struct {
	name        string
	connections int
	requests    [][]byte
}

type measured struct {
	rate    float64 // requests per second
	perCore float64 // requests per processor second; 0 = unknown
	memory  float64 // MB, the most while it ran; 0 = unknown
	delays  [3]time.Duration
}

func main() {
	var targets []target
	flag.Func("target", "NAME=URL or NAME=URL,PID,PID...; may be repeated", func(s string) error {
		name, rest, ok := strings.Cut(s, "=")
		if !ok {
			return fmt.Errorf("expected NAME=URL")
		}
		parts := strings.Split(rest, ",")
		u, err := url.Parse(parts[0])
		if err != nil || u.Host == "" {
			return fmt.Errorf("no address: %s", parts[0])
		}
		t := target{name: name, url: u}
		for _, p := range parts[1:] {
			pid, err := strconv.Atoi(p)
			if err != nil {
				return err
			}
			t.pids = append(t.pids, pid)
		}
		targets = append(targets, t)
		return nil
	})
	direct := flag.String("direct", "", "address of the application, without a proxy")
	host := flag.String("host", "bench.test", "Host of the requests")
	each := flag.Duration("time", 3*time.Second, "length of each of the measurements")
	before := flag.String("before", "", "load of the machine before anything was built or started (as in /proc/loadavg)")
	about := flag.String("about", "", "lines about the machine and the settings, printed above the table")
	only := flag.String("only", "", "measure only requests whose name begins with this, for example JSON")
	var sites capacity
	numbers := flag.String("sites", "", "measure how many sites the engine carries instead, for these numbers (capacity.go)")
	flag.StringVar(&sites.engine, "engine", "", "with -sites: the program")
	flag.StringVar(&sites.folder, "folder", "", "with -sites: a folder for its files")
	flag.StringVar(&sites.policy, "policy", "standard", "with -sites: policy of the sites")
	flag.IntVar(&sites.procs, "procs", 2, "with -sites: GOMAXPROCS of the engine")
	flag.IntVar(&sites.port, "port", 18790, "with -sites: the first of its three ports")
	report := flag.String("report", "", "also write the result to this file (Markdown)")
	flag.Parse()
	base, err := url.Parse(*direct)
	if err != nil || base.Host == "" || len(targets) == 0 && *numbers == "" {
		fail("usage: load -direct URL -target NAME=URL[,PID...] ...")
	}

	all := &strings.Builder{}
	out := io.MultiWriter(os.Stdout, all)
	if *before == "" {
		*before = loadNow()
	}
	busy := readLoad(*before)
	fmt.Fprintf(out, "%s- Machine: %s\n- Load before the start: %s\n", *about, machine(), busy.text)
	if *numbers != "" {
		fmt.Fprint(out, "- The engine looks for changes every second here (RELOAD_SECONDS=1; the default is 5)\n")
	} else {
		fmt.Fprintf(out, "- Each measurement: %s, fixed rate for the delay: %.0f%% of the slowest\n", *each, 100*fraction)
	}
	fmt.Fprintln(out)
	if busy.yes {
		fmt.Fprint(out, "**WARNING: the machine was busy with something else. These numbers are worth nothing for a comparison.**\n\n")
	}
	if *numbers != "" {
		sites.origin = base
		if err := sites.table(out, *numbers); err != nil {
			fail(err.Error())
		}
	} else {
		compare(out, target{name: "direct", url: base}, targets, kinds(*host), *only, *each)
	}
	fmt.Fprintf(out, "\nLoad at the end: %s\n", readLoad(loadNow()).text)
	if *report != "" {
		if err := os.WriteFile(*report, []byte(all.String()), 0o644); err != nil {
			fail(err.Error())
		}
	}
	if n := failures.Load(); n > 0 {
		fail(fmt.Sprintf("%d requests had no good answer, the last: %v", n, lastFailure.Load()))
	}
}

// compare measures every kind of request with every target.
func compare(out io.Writer, application target, targets []target, kinds []kind, only string, each time.Duration) {
	fmt.Fprintln(out, "| Request | Mode | Requests/s | Requests/s per core | Added delay p50 | p95 | p99 | Memory |")
	fmt.Fprintln(out, "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, k := range kinds {
		if !strings.HasPrefix(strings.ToLower(k.name), strings.ToLower(only)) {
			continue
		}
		for _, t := range append([]target{application}, targets...) {
			if err := t.try(k); err != nil {
				fail(fmt.Sprintf("%s, %s: %v", k.name, t.name, err))
			}
		}
		results := make([]measured, len(targets))
		slowest := 0.0
		for i, t := range targets {
			results[i] = t.fastest(k, each)
			if i == 0 || results[i].rate < slowest {
				slowest = results[i].rate
			}
		}
		rate := max(1, slowest*fraction)
		without := percentiles(application.fixed(k, rate, each))
		for i, t := range targets {
			with := percentiles(t.fixed(k, rate, each))
			for p := range with {
				results[i].delays[p] = with[p] - without[p]
			}
			r := results[i]
			fmt.Fprintf(out, "| %s | %s | %.0f | %s | %s | %s | %s | %s |\n", k.name, t.name, r.rate, number(r.perCore, ""),
				millis(r.delays[0]), millis(r.delays[1]), millis(r.delays[2]), number(r.memory, " MB"))
		}
	}
}

func fail(text string) {
	fmt.Fprintln(os.Stderr, "ERROR:", text)
	os.Exit(1)
}

func number(v float64, unit string) string {
	if v == 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f%s", v, unit)
}

func millis(d time.Duration) string { return fmt.Sprintf("%.2f ms", float64(d)/1e6) }

// ---- Requests ----------------------------------------------------------------------------

// kinds are ordinary requests of a school or shop: nothing in them may be refused.
func kinds(host string) []kind {
	random := rand.New(rand.NewPCG(1, 2)) // the same bytes in every run
	make16 := func(build func(i int) []byte) [][]byte {
		var out [][]byte
		for i := range variants {
			out = append(out, build(i))
		}
		return out
	}
	post := func(path, contentType string, body []byte) []byte {
		return append(fmt.Appendf(nil, "POST %s HTTP/1.1\r\nHost: %s\r\n%sContent-Type: %s\r\nContent-Length: %d\r\n\r\n", path, host, browser, contentType, len(body)), body...)
	}
	return []kind{
		{"GET", 32, make16(func(i int) []byte {
			return fmt.Appendf(nil, "GET /produk/daftar?halaman=%d&urut=nama&kategori=buku-tulis HTTP/1.1\r\nHost: %s\r\n%s\r\n", i+1, host, browser)
		})},
		{"Form, 2 KB", 32, make16(func(i int) []byte {
			return post("/pesanan/simpan", "application/x-www-form-urlencoded", form(i, 2<<10))
		})},
		{"JSON, 10 KB", 32, make16(func(i int) []byte { return post("/api/siswa", "application/json", rows(i, 10<<10)) })},
		{"JSON, 100 KB", 16, make16(func(i int) []byte { return post("/api/siswa", "application/json", rows(i, 100<<10)) })},
		{"Upload, 1 MB", 8, make16(func(i int) []byte {
			return post("/galeri/unggah", "multipart/form-data; boundary=batas-berkas-7d3f", upload(i, 1<<20, random))
		})},
	}
}

const browser = "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\r\n" +
	"Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\nAccept-Language: id-ID,id;q=0.9,en;q=0.8\r\n" +
	"Cookie: tema=gelap; bahasa=id; kunjungan=1764547200\r\n"

const sentence = "Mohon dikirim sebelum hari Senin, karena akan dipakai untuk kegiatan belajar di kelas. "

func form(i, size int) []byte {
	v := url.Values{"nama": {fmt.Sprintf("Siti Nurhaliza %d", i)}, "alamat": {"Jalan Melati No. 12, Bandung"}, "telepon": {"0812 3456 7890"},
		"email": {fmt.Sprintf("siti%d@contoh.test", i)}, "jumlah": {"3"}}
	body := v.Encode()
	note := "&catatan="
	for len(body)+len(note)+len(url.QueryEscape(sentence)) < size {
		note += url.QueryEscape(sentence)
	}
	return []byte(body + note)
}

func rows(i, size int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"kelas":"8B","data":[`)
	for n := 0; b.Len() < size-200; n++ {
		if n > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"nama":"Budi Santoso %d","kelas":"8B","nilai":%d.5,"aktif":true,"alamat":"Jalan Kenanga No. %d, Yogyakarta"}`, i*10000+n, n, 60+n%40, n%200)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// upload is a form with a photo: the first bytes of a JPEG file, then random ones.
func upload(i, size int, random *rand.Rand) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "--batas-berkas-7d3f\r\nContent-Disposition: form-data; name=\"judul\"\r\n\r\nKegiatan sekolah %d\r\n", i)
	b.WriteString("--batas-berkas-7d3f\r\nContent-Disposition: form-data; name=\"foto\"; filename=\"kegiatan.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n")
	b.WriteString("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
	for b.Len() < size {
		b.WriteByte(byte(random.Uint32()))
	}
	b.WriteString("\r\n--batas-berkas-7d3f--\r\n")
	return b.Bytes()
}

// ---- Connections -------------------------------------------------------------------------

var (
	failures    atomic.Int64
	lastFailure atomic.Value
)

// client is one connection that is used again and again.
type client struct {
	target target
	conn   net.Conn
	reader *bufio.Reader
}

func (c *client) do(request []byte) error {
	err := c.once(request)
	if err != nil {
		c.close() // the next request opens a new one
	}
	return err
}

func (c *client) once(request []byte) error {
	status, err := c.status(request)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("status %d", status)
	}
	return err
}

func (c *client) status(request []byte) (int, error) {
	if c.conn == nil {
		addr := c.target.url.Host
		if c.target.url.Port() == "" {
			addr = net.JoinHostPort(addr, map[string]string{"http": "80", "https": "443"}[c.target.url.Scheme])
		}
		conn, err := net.DialTimeout("tcp", addr, patience)
		if err != nil {
			return 0, err
		}
		if c.target.url.Scheme == "https" {
			conn = tls.Client(conn, &tls.Config{ServerName: c.target.url.Hostname(), InsecureSkipVerify: true}) // only measured, nothing secret is sent
		}
		c.conn, c.reader = conn, bufio.NewReaderSize(conn, 16<<10)
	}
	_ = c.conn.SetDeadline(time.Now().Add(patience))
	if _, err := c.conn.Write(request); err != nil {
		return 0, err
	}
	answer, err := http.ReadResponse(c.reader, nil)
	if err != nil {
		return 0, err
	}
	_, err = io.Copy(io.Discard, answer.Body)
	if answer.Close {
		c.close()
	}
	return answer.StatusCode, err
}

func (c *client) close() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func count(err error) bool {
	if err != nil {
		failures.Add(1)
		lastFailure.Store(err.Error())
	}
	return err == nil
}

// try sends every variant once: a refused request would only measure the block page.
func (t target) try(k kind) error {
	c := &client{target: t}
	defer c.close()
	for _, r := range k.requests {
		if err := c.do(r); err != nil {
			return fmt.Errorf("%w (is the application at the address of -direct behind it?)", err)
		}
	}
	return nil
}

// fastest measures the highest rate.
func (t target) fastest(k kind, length time.Duration) measured {
	var done atomic.Int64
	var wg sync.WaitGroup
	stop := t.watch()
	began := time.Now()
	for n := range k.connections {
		wg.Go(func() {
			c := &client{target: t}
			defer c.close()
			for i := n; time.Since(began) < length; i++ {
				if count(c.do(k.requests[i%variants])) {
					done.Add(1)
				}
			}
		})
	}
	wg.Wait()
	took := time.Since(began)
	cpu, memory := stop()
	r := measured{rate: float64(done.Load()) / took.Seconds(), memory: memory}
	if cpu > 0 {
		r.perCore = float64(done.Load()) / cpu.Seconds()
	}
	return r
}

// fixed starts requests at a constant rate and returns how long each took, with the time it
// waited for a connection.
func (t target) fixed(k kind, rate float64, length time.Duration) []time.Duration {
	const connections = 64
	total := max(1, int(rate*length.Seconds()))
	due := make(chan time.Time, total) // never full, so the clock never waits for the proxy
	delays := make([][]time.Duration, connections)
	var wg sync.WaitGroup
	for n := range connections {
		wg.Go(func() {
			c := &client{target: t}
			defer c.close()
			i := n
			for start := range due {
				i++
				if count(c.do(k.requests[i%variants])) {
					delays[n] = append(delays[n], time.Since(start))
				}
			}
		})
	}
	began := time.Now()
	for i := range total {
		at := began.Add(time.Duration(float64(i) / rate * float64(time.Second)))
		time.Sleep(time.Until(at))
		due <- time.Now() // not "at": a late timer is a fault of this program, not of the proxy
	}
	close(due)
	wg.Wait()
	return slices.Concat(delays...)
}

// percentiles returns p50, p95 and p99.
func percentiles(d []time.Duration) (out [3]time.Duration) {
	if len(d) == 0 {
		return out
	}
	slices.Sort(d)
	for i, p := range []float64{0.50, 0.95, 0.99} {
		out[i] = d[int(p*float64(len(d)-1)+0.5)]
	}
	return out
}

// ---- The machine -------------------------------------------------------------------------

// watch follows processor time and memory of the target until stop is called.
func (t target) watch() (stop func() (cpu time.Duration, megabytes float64)) {
	usage := func() (cpu time.Duration, kilobytes float64) {
		for _, pid := range t.pids {
			c, m := process(pid)
			cpu, kilobytes = cpu+c, kilobytes+m
		}
		return cpu, kilobytes
	}
	if len(t.pids) == 0 {
		return func() (time.Duration, float64) { return 0, 0 }
	}
	before, most := usage()
	quit, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case <-time.After(250 * time.Millisecond):
				_, m := usage()
				most = max(most, m)
			}
		}
	}()
	return func() (time.Duration, float64) {
		close(quit)
		<-done
		after, m := usage()
		return after - before, max(most, m) / 1024
	}
}

// process returns the processor time and the memory (KB) of one process.
func process(pid int) (cpu time.Duration, kilobytes float64) {
	if stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		// The name in brackets may hold spaces; utime and stime are fields 14 and 15, in 1/100 s.
		f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		user, _ := strconv.ParseFloat(f[11], 64)
		system, _ := strconv.ParseFloat(f[12], 64)
		pages, _ := strconv.ParseFloat(f[21], 64)
		return time.Duration((user + system) * float64(10*time.Millisecond)), pages * float64(os.Getpagesize()) / 1024
	}
	line, err := exec.Command("ps", "-o", "rss=,time=", "-p", strconv.Itoa(pid)).Output()
	f := strings.Fields(string(line))
	if err != nil || len(f) < 2 {
		return 0, 0
	}
	kilobytes, _ = strconv.ParseFloat(f[0], 64)
	return clock(f[1]), kilobytes
}

// clock reads the processor time of ps: 1:02:03.45, 2:03.45 or 1-02:03:04.
func clock(s string) time.Duration {
	days, rest, found := strings.Cut(s, "-")
	if !found {
		days, rest = "0", s
	}
	seconds, _ := strconv.ParseFloat(days, 64)
	seconds *= 24
	parts := strings.Split(rest, ":")
	for len(parts) < 3 {
		parts = append([]string{"0"}, parts...)
	}
	for i, part := range parts {
		n, _ := strconv.ParseFloat(part, 64)
		if i > 0 {
			seconds *= 60
		}
		seconds += n
	}
	return time.Duration(seconds * float64(time.Second))
}

func machine() string {
	name := runtime.GOARCH
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "model name" {
				name = strings.TrimSpace(value)
				break
			}
		}
	} else if b, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
		name = strings.TrimSpace(string(b))
	}
	return fmt.Sprintf("%s, %d cores, %s/%s; proxy, application and this program share it", name, runtime.NumCPU(), runtime.GOOS, runtime.GOARCH)
}

type load struct {
	yes  bool
	text string
}

func loadNow() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		b, _ = exec.Command("sysctl", "-n", "vm.loadavg").Output() // { 1.23 1.10 1.00 }
	}
	return string(b)
}

// readLoad: busy means that more than a quarter of the cores had work in the last minute.
func readLoad(s string) load {
	f := strings.Fields(strings.Trim(strings.TrimSpace(s), "{}"))
	if len(f) == 0 {
		return load{false, "unknown"}
	}
	one, _ := strconv.ParseFloat(strings.ReplaceAll(f[0], ",", "."), 64)
	return load{one > float64(runtime.NumCPU())/4, fmt.Sprintf("%.1f on %d cores", one, runtime.NumCPU())}
}
