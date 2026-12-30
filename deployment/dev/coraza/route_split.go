package main

// routes[].backends: the visitors of one path are shared out between several applications.

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httputil"
)

type routeBackend struct {
	Weight          int               `json:"weight"` // 0 = no visitors
	Origins         []origin          `json:"origins"`
	OriginOptions   originOptions     `json:"origin_options"`
	HealthCheck     originHealthCheck `json:"health_check"`
	RequestHeaders  *headerChanges    `json:"request_headers"`
	ResponseHeaders *headerChanges    `json:"response_headers"`
	// FailStatus answers when there are no origins: 503 (no running server, the default) or
	// 500 (the configuration names something that does not exist).
	FailStatus int `json:"fail_status"`
}

type compiledBackend struct {
	weight     int
	origin     string     // for the events
	proxy      *siteProxy // nil = failStatus
	failStatus int
	request    *compiledChanges
	response   *compiledChanges
}

// splitter chooses between the backends of a route. They keep the order of the settings.
type splitter struct {
	backends []compiledBackend
	total    int // of all weights
}

func compileSplit(s site, backends []routeBackend) (*splitter, error) {
	sp := &splitter{}
	for i, b := range backends {
		cb, err := compileBackend(s, b)
		if err == nil && cb.weight > math.MaxInt-sp.total {
			err = errors.New("the weights are too large")
		}
		if err != nil {
			if len(backends) > 1 {
				err = fmt.Errorf("backends[%d]: %w", i, err)
			}
			return nil, err
		}
		sp.total += cb.weight
		sp.backends = append(sp.backends, cb)
	}
	return sp, nil
}

func compileBackend(s site, b routeBackend) (cb compiledBackend, err error) {
	cb = compiledBackend{weight: b.Weight, failStatus: b.FailStatus}
	if b.Weight < 0 {
		return cb, fmt.Errorf("the weight %d is below 0", b.Weight)
	}
	switch cb.failStatus {
	case 0:
		cb.failStatus = http.StatusServiceUnavailable
	case http.StatusInternalServerError, http.StatusServiceUnavailable:
	default:
		return cb, fmt.Errorf("fail_status %d is not 500 or 503", b.FailStatus)
	}
	if cb.request, err = b.RequestHeaders.compileRequest(); err != nil {
		return cb, fmt.Errorf("request_headers: %w", err)
	}
	if cb.response, err = b.ResponseHeaders.compileResponse(); err != nil {
		return cb, fmt.Errorf("response_headers: %w", err)
	}
	if b.HealthCheck.EjectErrors == nil {
		b.HealthCheck.EjectErrors = s.HealthCheck.EjectErrors
	}
	if len(b.Origins) > 0 {
		own := site{Domain: s.Domain, Origins: b.Origins, OriginOptions: b.OriginOptions, HealthCheck: b.HealthCheck, Sticky: s.Sticky}
		cb.origin = firstOrigin(own)
		cb.proxy, err = newSiteProxy(own)
	}
	return cb, err
}

// adapt teaches the proxy of a backend what can be changed only inside of it. Every backend
// has a proxy of its own, so this touches no other route.
func (b *compiledBackend) adapt(host string, outer *compiledChanges) error {
	if b.proxy == nil || host == "" && outer == nil && b.response == nil {
		return nil
	}
	p, ok := b.proxy.Handler.(*httputil.ReverseProxy)
	if !ok {
		return fmt.Errorf("rewrite_host and response_headers do not work with a %T", b.proxy.Handler)
	}
	if host != "" {
		// Only the outgoing request: X-Forwarded-Host still names the host of the visitor.
		b.proxy.pool.options.HostHeader = "site"
		rewrite := p.Rewrite
		p.Rewrite = func(pr *httputil.ProxyRequest) {
			rewrite(pr)
			pr.Out.Host = host
		}
	}
	// The proxy writes the header of a WebSocket itself, past every ResponseWriter.
	before := p.ModifyResponse
	p.ModifyResponse = func(res *http.Response) error {
		if before != nil {
			if err := before(res); err != nil {
				return err
			}
		}
		if res.StatusCode == http.StatusSwitchingProtocols {
			b.response.apply(res.Header, false)
			outer.apply(res.Header, false)
		}
		return nil
	}
	return nil
}

// pick returns the backend for this request; nil when all weights are 0. Every request is
// decided anew, by chance, unless the route is sticky: then a visitor stays with the backend
// he met last, as long as its weight is not 0. Backends with the same servers cannot be told
// apart by his cookie, so chance decides between them.
func (sp *splitter) pick(r *http.Request) *compiledBackend {
	if sp.total <= 0 {
		return nil
	}
	if len(sp.backends) == 1 {
		return &sp.backends[0]
	}
	// An answer may be asked for twice (response_inspect.go). Both have to be the same page.
	q := reqFrom(r.Context())
	if q != nil && q.routed.backend != nil {
		return q.routed.backend
	}
	b := sp.at(rand.IntN(sp.total))
	if q != nil {
		latest := b.met(q)
		for i := range sp.backends {
			if other := &sp.backends[i]; other.weight > 0 {
				if place := other.met(q); place > latest {
					b, latest = other, place
				}
			}
		}
		q.routed.backend = b
	}
	return b
}

func (b *compiledBackend) met(q *reqInfo) int {
	if b.proxy == nil {
		return -1
	}
	return b.proxy.pool.met(q)
}

// at returns the backend that owns the place n of 0 ... total-1.
func (sp *splitter) at(n int) *compiledBackend {
	for i := range sp.backends {
		if n < sp.backends[i].weight {
			return &sp.backends[i]
		}
		n -= sp.backends[i].weight
	}
	return nil
}
