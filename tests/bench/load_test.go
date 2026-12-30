// go test tests/bench/load.go tests/bench/capacity.go tests/bench/load_test.go
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRequestsAreComplete(t *testing.T) {
	sizes := map[string][2]int{"GET": {0, 0}, "Form, 2 KB": {1500, 2048}, "JSON, 10 KB": {9000, 10240}, "JSON, 100 KB": {100000, 102400}, "Upload, 1 MB": {1 << 20, 1<<20 + 100}}
	for _, k := range kinds("a.test") {
		seen := map[string]bool{}
		for _, raw := range k.requests {
			reader := bufio.NewReader(bytes.NewReader(raw))
			r, err := http.ReadRequest(reader)
			if err != nil {
				t.Fatal(k.name, err)
			}
			body, err := io.ReadAll(r.Body)
			if want := sizes[k.name]; err != nil || reader.Buffered() > 0 || r.Host != "a.test" || len(body) < want[0] || len(body) > want[1] {
				t.Errorf("%s: %d bytes of body, %d too much, host %s, %v", k.name, len(body), reader.Buffered(), r.Host, err)
			}
			if strings.HasPrefix(k.name, "JSON") && !json.Valid(body) {
				t.Error(k.name, "is no JSON")
			}
			seen[string(raw)] = true
		}
		if len(seen) != variants {
			t.Errorf("%s: %d different requests", k.name, len(seen))
		}
	}
}

func server(t *testing.T, h http.HandlerFunc) target {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	return target{name: "test", url: u, pids: []int{os.Getpid()}}
}

// A server that stands still for 300 ms: at a fixed rate everybody who comes in that time
// waits. A program that sends the next request only after an answer would see one slow one.
func TestAPauseCountsForAllWhoWait(t *testing.T) {
	var began atomic.Int64
	s := server(t, func(w http.ResponseWriter, r *http.Request) {
		began.CompareAndSwap(0, time.Now().UnixNano())
		if since := time.Since(time.Unix(0, began.Load())); since > 300*time.Millisecond && since < 600*time.Millisecond {
			time.Sleep(600*time.Millisecond - since)
		}
	})
	delays := s.fixed(kinds("a.test")[0], 200, time.Second)
	slow := 0
	for _, d := range delays {
		if d > 50*time.Millisecond {
			slow++
		}
	}
	if len(delays) != 200 || slow < 35 {
		t.Errorf("%d answers, %d of them slow; about 50 people came while the server stood still", len(delays), slow)
	}
}

func TestARefusedRequestIsNoMeasurement(t *testing.T) {
	refuses := server(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	if err := refuses.try(kinds("a.test")[0]); err == nil || !strings.Contains(err.Error(), "status 403") {
		t.Error("a proxy that refuses the requests would look very fast:", err)
	}
}

func TestFastestCountsAnswersAndMemory(t *testing.T) {
	var asked atomic.Int64
	s := server(t, func(w http.ResponseWriter, r *http.Request) { asked.Add(1) })
	k := kinds("a.test")[0]
	k.connections = 2
	failures.Store(0)
	began := time.Now()
	m := s.fastest(k, 300*time.Millisecond)
	took, seen := time.Since(began).Seconds(), float64(asked.Load())
	if seen == 0 || m.rate > seen/0.3 || m.rate < seen/took {
		t.Errorf("%.0f requests per second, the server saw %.0f in %.2f s", m.rate, seen, took)
	}
	if m.memory < 5 || m.perCore == 0 || failures.Load() != 0 {
		t.Errorf("%+v, %d failures", m, failures.Load())
	}
}

func TestSitesForTheCapacity(t *testing.T) {
	origin, _ := url.Parse("http://127.0.0.1:81")
	c := capacity{policy: "strict", origin: origin}
	for _, own := range []bool{false, true} {
		var sites []struct {
			Domain, Mode, Policy string
			Origins              []struct{ Addr string }
			Exceptions           []struct{ Path string } `json:"rule_exceptions"`
		}
		if err := json.Unmarshal(c.sites(3, own, "monitor"), &sites); err != nil || len(sites) != 3 {
			t.Fatal(err, len(sites))
		}
		if sites[0].Mode != "monitor" || sites[1].Mode != "block" || sites[2].Domain != siteName(2) || sites[1].Policy != "strict" || sites[1].Origins[0].Addr != "127.0.0.1:81" {
			t.Errorf("%+v", sites)
		}
		if own != (len(sites[1].Exceptions) == 1 && sites[1].Exceptions[0].Path != sites[2].Exceptions[0].Path) {
			t.Errorf("exceptions: %+v", sites)
		}
	}
}

func TestPercentilesAndClock(t *testing.T) {
	var d []time.Duration
	for i := 100; i > 0; i-- {
		d = append(d, time.Duration(i))
	}
	if got := percentiles(d); got != [3]time.Duration{51, 95, 99} {
		t.Error(got)
	}
	if percentiles(nil) != [3]time.Duration{} {
		t.Error("no measurement")
	}
	for text, want := range map[string]time.Duration{"0:01.50": 1500 * time.Millisecond, "2:03.45": 123450 * time.Millisecond,
		"01:02:03": 3723 * time.Second, "1-00:00:01": 86401 * time.Second} {
		if got := clock(text); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
	for text, want := range map[string]bool{"{ 99.10 1.0 1.0 }": true, "0.05 0.1 0.2 1/200 123": false, "": false, "{ 99,10 1,0 1,0 }": true} {
		if readLoad(text).yes != want {
			t.Errorf("%q: busy %v", text, !want)
		}
	}
}
