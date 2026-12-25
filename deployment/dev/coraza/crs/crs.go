// Package crs holds the OWASP Core Rule Set that is compiled into the engine.
//
// The files under rules are those of the release, unchanged. What the engine does
// differently is written in crs_tuned.go and crs_rce_variants.go and applied at the start,
// so an update only replaces files: see update.sh.
//
// The Go module coraza-coreruleset is not used, because it does not follow the releases of
// the long-term support line (4.25.x). @coraza.conf-recommended is the one from its version
// 4.7.0; the files of CRS do not include it.
package crs

import (
	"embed"
	"io/fs"
)

//go:embed rules
var files embed.FS

// FS has @crs-setup.conf.example, @coraza.conf-recommended and @owasp_crs/*.
var FS = func() fs.FS {
	rules, err := fs.Sub(files, "rules")
	if err != nil {
		panic(err) // only for a name that is not valid
	}
	return rules
}()
