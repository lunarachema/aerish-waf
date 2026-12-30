// How many sites one engine carries: for each number of sites the time to start, the memory
// and how long one changed site takes to be live. Started by SITES="1 500 5000" tests/bench/run.sh.
//
// Each number is measured twice: all sites with the same rules (they share them in memory),
// and each site with an exception of its own.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	attack     = "/.env" // refused in mode block, answered by the application in mode monitor
	startLimit = 2 * time.Minute
)

type capacity struct {
	engine string // the program
	folder string // for the files of the engine
	port   int    // the first of three
	procs  int    // GOMAXPROCS of the engine
	policy string
	origin *url.URL
}

type carried struct {
	start, change time.Duration
	memory        [2]float64 // MB: after the start, and after requests and the change
}

func (c capacity) table(out io.Writer, numbers string) error {
	fmt.Fprintln(out, "| Sites | Rules | Start | Memory after the start | One changed site is live after | Memory after that |")
	fmt.Fprintln(out, "| ---: | --- | ---: | ---: | ---: | ---: |")
	if _, err := c.measure(1, false); err != nil { // the first start of a program is slower: the system checks it
		return err
	}
	for _, field := range strings.Fields(numbers) {
		n, err := strconv.Atoi(field)
		if err != nil || n < 1 {
			return fmt.Errorf("no number of sites: %s", field)
		}
		for _, own := range []bool{false, true} {
			got, err := c.measure(n, own)
			if err != nil {
				return fmt.Errorf("%d sites: %w", n, err)
			}
			rules := "the same"
			if own {
				rules = "each with its own exception"
			}
			fmt.Fprintf(out, "| %d | %s | %.2f s | %.0f MB | %.2f s | %.0f MB |\n", n, rules, got.start.Seconds(), got.memory[0], got.change.Seconds(), got.memory[1])
		}
	}
	return nil
}

// sites is the content of sites.json. The first site is the one that changes its mode.
func (c capacity) sites(n int, own bool, firstMode string) []byte {
	type object = map[string]any
	var list []object
	for i := range n {
		site := object{"id": fmt.Sprintf("s%d", i), "domain": siteName(i), "mode": "block", "policy": c.policy,
			"origins": []object{{"scheme": "http", "host": c.origin.Hostname(), "port": c.origin.Port(), "addr": c.origin.Host}}}
		if own {
			site["rule_exceptions"] = []object{{"rule_id": 942100, "scoped": true, "path": fmt.Sprintf("/laporan-%d", i), "enabled": true}}
		}
		list = append(list, site)
	}
	list[0]["mode"] = firstMode
	b, _ := json.Marshal(list) // only texts and numbers
	return b
}

func siteName(i int) string { return fmt.Sprintf("situs-%d.test", i) }

func (c capacity) measure(n int, own bool) (got carried, err error) {
	folder, err := os.MkdirTemp(c.folder, "engine")
	if err != nil {
		return got, err
	}
	defer os.RemoveAll(folder)
	for _, name := range []string{"data", "certs", "modsec", "acme", "logs"} {
		if err := os.MkdirAll(filepath.Join(folder, name), 0o755); err != nil {
			return got, err
		}
	}
	file := filepath.Join(folder, "data", "sites.json")
	if err := os.WriteFile(file, c.sites(n, own, "monitor"), 0o644); err != nil {
		return got, err
	}
	output, err := os.Create(filepath.Join(folder, "waf.log"))
	if err != nil {
		return got, err
	}
	defer output.Close()
	program := exec.Command(c.engine)
	program.Stdout, program.Stderr = output, output
	program.Env = append(os.Environ(), "SITES_JSON="+file, "CERTS_DIR="+filepath.Join(folder, "certs"), "MODSEC_DIR="+filepath.Join(folder, "modsec"),
		"ACME_WEBROOT="+filepath.Join(folder, "acme"), "SECURITY_LOG_DIR="+filepath.Join(folder, "logs"), "DRAIN_SECONDS=0", "RELOAD_SECONDS=1",
		fmt.Sprintf("GOMAXPROCS=%d", c.procs), fmt.Sprintf("PORT=%d", c.port), fmt.Sprintf("TLS_PORT=%d", c.port+1), fmt.Sprintf("HEALTH_PORT=%d", c.port+2))
	began := time.Now()
	if err := program.Start(); err != nil {
		return got, err
	}
	defer func() {
		_ = program.Process.Kill()
		_ = program.Wait()
	}()
	// Ready is not enough: the last site has to answer with its rules.
	if got.start, err = c.until(began, siteName(n-1), attack, http.StatusForbidden, n == 1); err != nil {
		return got, err
	}
	_, kilobytes := process(program.Process.Pid)
	got.memory[0] = kilobytes / 1024
	for i := range min(n, 100) {
		if status := c.ask(siteName(i), "/"); status != http.StatusOK {
			return got, fmt.Errorf("%s answers %d", siteName(i), status)
		}
	}

	// As the Console does it: a new file, then renamed.
	if err := os.WriteFile(file+".new", c.sites(n, own, "block"), 0o644); err != nil {
		return got, err
	}
	began = time.Now()
	if err := os.Rename(file+".new", file); err != nil {
		return got, err
	}
	if got.change, err = c.until(began, siteName(0), attack, http.StatusForbidden, false); err != nil {
		return got, err
	}
	_, kilobytes = process(program.Process.Pid)
	got.memory[1] = kilobytes / 1024
	return got, nil
}

// until asks until the answer has this status. The only site is in mode monitor at the start,
// so any answer of the application will do for it.
func (c capacity) until(began time.Time, host, path string, status int, only bool) (time.Duration, error) {
	last := 0
	for time.Since(began) < startLimit {
		if last = c.ask(host, path); last == status || only && last == http.StatusOK {
			return time.Since(began), nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, fmt.Errorf("%s%s still answers %d after %s", host, path, last, startLimit)
}

// ask returns the status, 0 without an answer.
func (c capacity) ask(host, path string) int {
	t := target{url: &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", c.port)}}
	one := &client{target: t}
	defer one.close()
	status, _ := one.status(fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", path, host, browser))
	return status
}
