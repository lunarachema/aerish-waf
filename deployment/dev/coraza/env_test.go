package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

// Both come from .env, where nothing checks them before the engine starts.
func TestPolicyOfTheEnvironment(t *testing.T) {
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	for _, c := range []struct{ policy, override, wantPolicy, wantOverride, complains string }{
		{"", "", "standard", "", ""},
		{" Strict", "detectiononly ", "strict", "DetectionOnly", ""},
		{"high", "", "standard", "", `DEFAULT_POLICY is "high"`},
		{"", "monitor", "standard", "", `ENGINE_OVERRIDE is "monitor"`},
	} {
		said.Reset()
		t.Setenv("DEFAULT_POLICY", c.policy)
		t.Setenv("ENGINE_OVERRIDE", c.override)
		if policy, override := policyEnv(); policy != c.wantPolicy || override != c.wantOverride {
			t.Errorf("%q and %q: %q and %q", c.policy, c.override, policy, override)
		}
		if c.complains == "" && said.Len() > 0 || !strings.Contains(said.String(), c.complains) {
			t.Errorf("%q and %q: the log says %q", c.policy, c.override, said.String())
		}
	}
}

// Whoever forgets the emergency setting has no protection. Everybody who watches the engine has
// to be able to see that, and that a word with a mistake does nothing.
func TestForcedModeIsTold(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	const attack = "/?id=1%27%20OR%20%271%27=%271"
	for _, c := range []struct {
		word, mode, unknown string
		answer              int
	}{
		{"", "", "", 403}, {"detectiononly", "DetectionOnly", "", 200}, {"Off", "Off", "", 200}, {"On", "On", "", 403}, {"DetectOnly", "", "DetectOnly", 403},
	} {
		t.Setenv("ENGINE_OVERRIDE", c.word)
		lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, answer("a"))}})
		if got := lab.get("a.test", attack); got != c.answer {
			t.Errorf("%q: the attack got %d, want %d", c.word, got, c.answer)
		}
		if s := statusOf(t, lab); s.EngineOverride != c.mode || s.EngineOverrideUnknown != c.unknown {
			t.Errorf("%q: /status says %q and %q", c.word, s.EngineOverride, s.EngineOverrideUnknown)
		}
		_, text := lab.control("GET", "/metrics", "", "")
		for _, mode := range overrides {
			if want := fmt.Sprintf("aerish_engine_override{mode=%q} %d\n", mode, int(boolMetric(mode == c.mode))); !strings.Contains(text, want) {
				t.Errorf("%q: /metrics lacks %s", c.word, want)
			}
		}
	}
}

func TestLanguageOfTheEnvironment(t *testing.T) {
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	for _, c := range []struct{ value, want, complains string }{
		{"", "id", ""}, {" ", "id", ""}, {"id", "id", ""}, {" EN ", "en", ""}, {"fr", "id", `DEFAULT_LANG is "fr", not id or en`},
	} {
		said.Reset()
		t.Setenv("DEFAULT_LANG", c.value)
		if got := langEnv(); got != c.want || c.complains == "" && said.Len() > 0 || !strings.Contains(said.String(), c.complains) {
			t.Errorf("%q: %q, and the log says %q", c.value, got, said.String())
		}
	}
}

// A number that is none does nothing. It has to be named, or its owner believes that it counts.
func TestNumbersOfTheEnvironment(t *testing.T) {
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	for _, c := range []struct {
		value     string
		idle      time.Duration
		rate      int64
		complains string
	}{
		{"", 60 * time.Second, 500, ""},
		{" 90 ", 90 * time.Second, 90, ""},
		{"0", 60 * time.Second, 0, `CLIENT_IDLE_SECONDS is "0", not a whole number from 1`},
		{"60s", 60 * time.Second, 500, `CLIENT_MIN_BODY_RATE is "60s", not a whole number from 0 to a billion. 500 is used.`},
		{"-1", 60 * time.Second, 500, `CLIENT_IDLE_SECONDS is "-1"`},
	} {
		said.Reset()
		t.Setenv("CLIENT_IDLE_SECONDS", c.value)
		t.Setenv("CLIENT_MIN_BODY_RATE", c.value)
		if got := timeoutsFromEnv(); got.idle != c.idle || got.minRate != c.rate {
			t.Errorf("%q: %s and %d", c.value, got.idle, got.minRate)
		}
		if c.complains == "" && said.Len() > 0 || !strings.Contains(said.String(), c.complains) {
			t.Errorf("%q: the log says %q", c.value, said.String())
		}
	}
}
