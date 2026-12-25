package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 103 Early Hints only announces the answer. The log must show the answer itself.
func TestEarlyHintsAreNotTheStatus(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</a.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusNotFound)
	})
	res := passThrough(up, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if res.Status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.Status)
	}
}
