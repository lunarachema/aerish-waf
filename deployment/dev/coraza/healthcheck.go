package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultHealthcheckURL = "http://127.0.0.1:18081/healthz"

// wantHealthcheck recognizes the small self-probe used by the distroless image.
// Keeping the probe in the main binary avoids adding a shell/curl just for Docker's
// HEALTHCHECK and lets the runtime image remain non-root and minimal.
func wantHealthcheck(args []string) (bool, string) {
	for i, arg := range args[1:] {
		switch strings.ToLower(strings.TrimSpace(arg)) {
		case "--healthcheck", "healthcheck":
			if i+2 < len(args) && strings.TrimSpace(args[i+2]) != "" {
				return true, strings.TrimSpace(args[i+2])
			}
			if v := strings.TrimSpace(os.Getenv("HEALTHCHECK_URL")); v != "" {
				return true, v
			}
			return true, defaultHealthcheckURL
		}
	}
	return false, ""
}

func runHealthcheck(rawURL string) int {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: %s returned %s: %s\n", rawURL, resp.Status, strings.TrimSpace(string(body)))
		return 1
	}
	return 0
}

// wantWait reports whether this is "--wait 30", and how long. With 0 or a wrong number it still is:
// a second engine must never start beside the one that is about to stop.
func wantWait(args []string) (bool, time.Duration) {
	if len(args) < 2 || args[1] != "--wait" {
		return false, 0
	}
	if len(args) == 3 {
		if n, err := strconv.Atoi(args[2]); err == nil && n > 0 {
			return true, time.Duration(n) * time.Second
		}
	}
	return true, 0
}
