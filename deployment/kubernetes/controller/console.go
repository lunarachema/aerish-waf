package main

// The Console keeps its sites in its own volume. In Kubernetes the engines cannot see that
// volume, so every gateway pod asks the Console for the files over HTTP and is told at once
// when one changed (long poll).
//
// The Console may be away: a gateway pod that starts then uses the copy in a Secret, which
// the leading pod keeps up to date.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	bundlePath   = "/internal/gateway/files"
	bundleMax    = 64 << 20
	cacheMax     = 900 << 10 // a Secret holds 1 MiB
	cacheParts   = 4         // so many Secrets at most; they are a part of the chart
	cacheKey     = "files.json.gz"
	consoleGrace = 60 * time.Second // before serving without the sites of the Console
	consoleFirst = 5 * time.Second
	consoleRetry = 3 * time.Second
)

// bundle is the content of the Console's files, by the name they have for the engine:
// "sites.json", "geo/...", "certs/<folder>/fullchain.pem".
type bundle struct {
	files map[string][]byte
	etag  string
	fresh bool // the volume of the Console is new, nobody has saved a site in it
}

// bundleNames is what may be in a bundle. The names become paths, so nothing else is taken.
var bundleNames = map[string]bool{
	sitesFile: true, settingsFileName: true, "global-blocklist.json": true, "tor-exit-nodes.json": true, "datacenter-cidrs.json": true,
	"threat-intel-blocklist.conf": true, "auto-ban-blocklist.conf": true, "geo/ip-country-ipv4.csv.gz": true,
	"geo/ip-country-ipv6.csv.gz": true,
}

// cachedNames is the part that goes into the Secret: what was set up by hand, and bans. The rest
// are downloads that can be large and come again.
var cachedNames = map[string]bool{sitesFile: true, settingsFileName: true, "global-blocklist.json": true,
	"auto-ban-blocklist.conf": true, "tor-exit-nodes.json": true}

func bundleName(name string) bool {
	if rest, ok := strings.CutPrefix(name, certsPrefix); ok {
		folder, file, ok := strings.Cut(rest, "/")
		return ok && folder != "" && folder[0] != '.' && !strings.ContainsAny(folder, `\`) && folder == path.Clean(folder) &&
			(file == chainFile || file == keyFile || file == "client-ca.pem")
	}
	return bundleNames[name]
}

func decodeBundle(raw []byte) (map[string][]byte, error) {
	var in struct {
		Files map[string][]byte `json:"files"` // base64
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for name, content := range in.Files {
		if bundleName(name) {
			out[name] = content
		}
	}
	var sites []json.RawMessage
	if err := json.Unmarshal(out[sitesFile], &sites); err != nil {
		return nil, fmt.Errorf("%s: %w", sitesFile, err)
	}
	return out, nil
}

type consoleSync struct {
	url    string
	key    string
	wait   time.Duration
	client *http.Client
	cache  func(context.Context) ([]byte, error) // the Secret
	wake   func()

	mu      sync.Mutex
	current *bundle
	live    bool // from the Console itself, not from the Secret
	gaveUp  bool
	problem string
}

func newConsoleSync(url, key string, wait time.Duration, cache func(context.Context) ([]byte, error), wake func()) *consoleSync {
	return &consoleSync{url: url, key: key, wait: wait, cache: cache, wake: wake, client: &http.Client{
		Timeout:       wait + 30*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// files returns the files of the Console. ready is false while it is too early to serve
// without them.
func (c *consoleSync) files() (files map[string][]byte, live, ready bool) {
	if c == nil {
		return nil, false, true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return nil, false, c.gaveUp
	}
	return c.current.files, c.live, true
}

func (c *consoleSync) NeedLeaderElection() bool { return false }

func (c *consoleSync) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("console")
	began := time.Now()
	for ctx.Err() == nil {
		c.mu.Lock()
		etag, first := "", c.current == nil && !c.gaveUp
		if c.current != nil {
			etag = c.current.etag
		}
		c.mu.Unlock()

		limit := c.wait + 20*time.Second
		if first {
			limit = consoleFirst
		}
		next, err := c.fetch(ctx, etag, limit)
		if ctx.Err() != nil {
			return nil
		}
		if err == nil && next != nil && next.fresh {
			if had, unread := c.hadSites(ctx); unread != nil {
				next, err = nil, fmt.Errorf("the Console has a new volume, and the copy of its sites cannot be read: %w", unread)
			} else if had {
				next, err = nil, errNewVolume
			}
		}
		c.report(logger.Info, err)
		if err == nil {
			if next != nil {
				c.set(next, true)
			}
			continue
		}
		if first {
			if files, cacheErr := c.fromCache(ctx); cacheErr == nil {
				logger.Info("starting with the copy of the Console's sites")
				c.set(&bundle{files: files}, false)
			} else if time.Since(began) > consoleGrace {
				logger.Info("the Console does not answer and there is no copy of its sites, serving only the Ingresses")
				c.mu.Lock()
				c.gaveUp = true
				c.mu.Unlock()
				c.wake()
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(consoleRetry):
		}
	}
	return nil
}

// errNewVolume: a lost volume must not take the sites offline. The Console has a sites.json again as
// soon as its backup is restored there or a site is saved.
var errNewVolume = errors.New("the Console has a new, empty volume. The sites it had before stay in use until its backup is restored or a site is saved there")

// An error means: not known. Then nothing of the empty volume is taken over.
func (c *consoleSync) hadSites(ctx context.Context) (bool, error) {
	files, _, _ := c.files()
	if files == nil {
		var err error
		files, err = c.fromCache(ctx)
		if errors.Is(err, errNoCopy) || apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	var sites []json.RawMessage
	return json.Unmarshal(files[sitesFile], &sites) == nil && len(sites) > 0, nil
}

// errNoCopy: this cluster never had a site from a Console.
var errNoCopy = errors.New("there is no copy")

func (c *consoleSync) set(b *bundle, live bool) {
	c.mu.Lock()
	c.current, c.live = b, live
	c.mu.Unlock()
	c.wake()
}

// report logs a problem once, and once that it is over.
func (c *consoleSync) report(log func(string, ...any), err error) {
	message := ""
	if err != nil {
		message = err.Error()
	}
	c.mu.Lock()
	changed := c.problem != message
	c.problem = message
	c.mu.Unlock()
	if changed && message != "" {
		log("the files of the Console could not be fetched", "reason", message)
	} else if changed {
		log("connected to the Console")
	}
}

// fetch returns nil without an error when nothing changed.
func (c *consoleSync) fetch(ctx context.Context, etag string, limit time.Duration) (*bundle, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%s?wait=%d", c.url, bundlePath, int(c.wait.Seconds())), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Aerish-Key", c.key)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified:
		return nil, nil
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("the Console answered %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, bundleMax+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > bundleMax {
		return nil, errors.New("the answer is too large")
	}
	files, err := decodeBundle(raw)
	if err != nil {
		return nil, err
	}
	return &bundle{files, res.Header.Get("ETag"), res.Header.Get("X-Aerish-New") == "1"}, nil
}

func (c *consoleSync) fromCache(ctx context.Context) (map[string][]byte, error) {
	packed, err := c.cache(ctx)
	if err != nil {
		return nil, err
	}
	return unpackCache(packed)
}

func unpackCache(packed []byte) (map[string][]byte, error) {
	if len(packed) == 0 {
		return nil, errNoCopy
	}
	gz, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(gz, bundleMax))
	if err != nil {
		return nil, err
	}
	return decodeBundle(raw)
}

// packCache returns the copy for the Secret; the same files always give the same bytes.
func packCache(files map[string][]byte) ([]byte, error) {
	part := map[string][]byte{}
	for name, content := range files {
		if cachedNames[name] || strings.HasPrefix(name, certsPrefix) {
			part[name] = content
		}
	}
	raw, err := json.Marshal(map[string]any{"files": part})
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	_, _ = gz.Write(raw)
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// The copy lies in one Secret or, with hundreds of certificates, in several. Each says to which copy
// it belongs, because they cannot be written all at once.
const (
	cacheCount = "parts"
	cacheSum   = "sum"
)

func copySecret(name string, part int) string {
	if part == 0 {
		return name
	}
	return fmt.Sprintf("%s-%d", name, part)
}

func loadCopy(ctx context.Context, c client.Reader, namespace, name string) ([]byte, error) {
	var packed []byte
	count, sum := 1, ""
	for i := 0; i < count; i++ {
		var s core.Secret
		if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: copySecret(name, i)}, &s); err != nil {
			return nil, err
		}
		if i == 0 {
			sum = string(s.Data[cacheSum])
			if n, err := strconv.Atoi(string(s.Data[cacheCount])); err == nil && n > 1 && n <= cacheParts {
				count = n
			}
		} else if string(s.Data[cacheSum]) != sum {
			return nil, errors.New("the copy is being written")
		}
		packed = append(packed, s.Data[cacheKey]...)
	}
	return packed, nil
}

// saveCopy writes the first part last: until then the old copy, or none, is what a new pod finds.
func saveCopy(ctx context.Context, read client.Reader, write client.Writer, namespace, name string, packed []byte) error {
	count := max(1, (len(packed)+cacheMax-1)/cacheMax)
	if count > cacheParts {
		return fmt.Errorf("the sites and certificates of the Console are too large to keep a copy of them (%d KB): new gateway pods cannot serve them while the Console is away", len(packed)>>10)
	}
	hash := sha256.Sum256(packed)
	sum := hex.EncodeToString(hash[:])
	for i := count - 1; i >= 0; i-- {
		var s core.Secret
		if err := read.Get(ctx, types.NamespacedName{Namespace: namespace, Name: copySecret(name, i)}, &s); err != nil {
			return err
		}
		part := packed[i*cacheMax : min(len(packed), (i+1)*cacheMax)]
		if string(s.Data[cacheSum]) == sum && bytes.Equal(s.Data[cacheKey], part) {
			continue
		}
		s.Data = map[string][]byte{cacheKey: part, cacheCount: []byte(strconv.Itoa(count)), cacheSum: []byte(sum)}
		if err := write.Update(ctx, &s); err != nil {
			return err
		}
	}
	return nil
}
