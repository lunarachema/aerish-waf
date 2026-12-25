package main

// The largest request body a site accepts. More than that is answered with 413, before
// the origin hears of the request when the size is announced, and in the middle of the
// upload when it is not (chunked). Nothing is held in memory for this.

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

// bodyLimitCfg.MaxBodySize is a number of bytes or a size like 500k, 50m or 1g. "0" means
// no limit, missing means CLIENT_MAX_BODY_SIZE, and without that 50 MB.
type bodyLimitCfg struct {
	MaxBodySize string `json:"max_body_size"`
}

const defaultBodyLimit = 50 << 20

var errBodyTooLarge = errors.New("the request body is larger than this site accepts")

func parseBodySize(s string) (size int64, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	unit := int64(1)
	for suffix, factor := range map[string]int64{"k": 1 << 10, "m": 1 << 20, "g": 1 << 30} {
		if number, found := strings.CutSuffix(s, suffix); found {
			s, unit = strings.TrimSpace(number), factor
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/unit {
		return 0, false
	}
	return n * unit, true
}

func globalBodyLimit() int64 {
	if n, ok := parseBodySize(env("CLIENT_MAX_BODY_SIZE", "")); ok {
		return n
	}
	return defaultBodyLimit
}

// compileBodyLimit returns the limit in bytes, 0 = none.
func compileBodyLimit(cfg bodyLimitCfg, global int64, report reportFunc) int64 {
	if n, ok := parseBodySize(cfg.MaxBodySize); ok {
		return n
	}
	if strings.TrimSpace(cfg.MaxBodySize) != "" {
		report("body_limit.max_body_size", "Not a size: "+cfg.MaxBodySize+". The general limit applies.")
	}
	return global
}

// limitBody reports whether the announced size is too large. If the size is not announced
// it is counted while the body is read, and exceeded is set.
func limitBody(r *http.Request, limit int64, exceeded *atomic.Bool) (tooLarge bool) {
	if limit <= 0 || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	if r.ContentLength > limit {
		return true
	}
	if r.ContentLength < 0 {
		r.Body = &limitedBody{ReadCloser: r.Body, left: limit, exceeded: exceeded}
	}
	return false
}

type limitedBody struct {
	io.ReadCloser
	left     int64
	exceeded *atomic.Bool
}

func (l *limitedBody) Read(p []byte) (int, error) {
	if l.left < 0 {
		return 0, errBodyTooLarge
	}
	if int64(len(p)) > l.left+1 {
		p = p[:l.left+1] // one byte more shows that there is more
	}
	n, err := l.ReadCloser.Read(p)
	if l.left -= int64(n); l.left < 0 {
		l.exceeded.Store(true)
		return n, errBodyTooLarge
	}
	return n, err
}
