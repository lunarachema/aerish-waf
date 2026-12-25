package main

// The control port of the engine in this pod.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type engineClient struct {
	url    string
	key    string
	client *http.Client
}

type engineSiteError struct {
	Domain  string `json:"domain"`
	Error   string `json:"error"`
	Serving string `json:"serving"`
	Ingress bool   `json:"ingress"`
}

type engineStatus struct {
	Config struct {
		LastError  string            `json:"last_error"`
		SiteErrors []engineSiteError `json:"site_errors"`
		Ingress    struct {
			SHA256    string `json:"sha256"`
			LastError string `json:"last_error"`
		} `json:"ingress"`
	} `json:"config"`
}

func newEngineClient(url, key string) *engineClient {
	return &engineClient{url: url, key: key, client: &http.Client{Timeout: 85 * time.Second}}
}

// ask returns what the engine thinks of its files. With reload it reads them first, which
// costs as much as a restart when there are many hosts.
func (e *engineClient) ask(ctx context.Context, reload bool) (*engineStatus, error) {
	method, path := http.MethodGet, "/status"
	if reload {
		method, path = http.MethodPost, "/reload"
	}
	req, err := http.NewRequestWithContext(ctx, method, e.url+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Aerish-Key", e.key)
	res, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the engine answered %d", res.StatusCode)
	}
	st := &engineStatus{}
	return st, json.NewDecoder(io.LimitReader(res.Body, 32<<20)).Decode(st)
}
