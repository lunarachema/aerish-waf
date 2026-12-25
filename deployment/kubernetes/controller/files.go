package main

// The folders this container shares with the engine. Every file is replaced in one step,
// and only when its content changed.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	sitesFile         = "sites.json"
	ingressFile       = "ingress-sites.json"
	settingsFileName  = "engine-settings.json"
	defaultCertFolder = "_default"
	chainFile         = "fullchain.pem"
	keyFile           = "privkey.pem"
	certsPrefix       = "certs/"
	copyFile          = "console-copy.json.gz" // for a restart of this container while the Console is away
)

// folder mirrors a set of files into a directory. Files somebody else put there, such as
// the folder of a mounted volume, are left alone: only what is known is removed.
type folder struct {
	dir     string
	managed map[string]bool // written by this process, or found at the start
}

func openFolder(dir string) (*folder, error) {
	f := &folder{dir: dir, managed: map[string]bool{}}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, path)
			f.managed[filepath.ToSlash(rel)] = true
		}
		return err
	})
	return f, err
}

// sync writes the files that changed and removes those that are no longer wanted.
func (f *folder) sync(want map[string][]byte, order ...string) (changed bool, err error) {
	names := make([]string, 0, len(want))
	last := map[string]bool{}
	for _, name := range order {
		last[name] = true
	}
	for name := range want {
		if !last[name] {
			names = append(names, name)
		}
	}
	for _, name := range order {
		if _, ok := want[name]; ok {
			names = append(names, name)
		}
	}
	for _, name := range names {
		wrote, err := writeFile(filepath.Join(f.dir, filepath.FromSlash(name)), want[name])
		if err != nil {
			return changed, err
		}
		f.managed[name] = true
		changed = changed || wrote
	}
	for name := range f.managed {
		if _, ok := want[name]; ok {
			continue
		}
		path := filepath.Join(f.dir, filepath.FromSlash(name))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return changed, err
		}
		if strings.Contains(name, "/") {
			_ = os.Remove(filepath.Dir(path)) // only when it is empty
		}
		delete(f.managed, name)
		changed = true
	}
	return changed, nil
}

func writeFile(path string, content []byte) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, content) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(content)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}

// selfSigned is for names without a certificate of their own.
func selfSigned(now time.Time) (certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return certificate{}, err
	}
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Aerish WAF default certificate"}, DNSNames: []string{"default.invalid"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return certificate{}, err
	}
	return certificate{
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}
