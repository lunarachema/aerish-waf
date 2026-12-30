// OWASP CRS as it is, in the same Coraza as the engine, without anything of Aerish: the
// comparison of tests/crs/run.sh with UNCHANGED=1. It shows which results come from the
// changes of the engine and which are the same with every WAF that uses these rules.
//
// run.sh builds it inside the module of the engine, so both have the same version of Coraza
// and the same rule files.
package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"aerish.com/coraza-waf/crs"
	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
)

func main() { // unchanged <address,paranoia level,threshold>...
	failed := make(chan error)
	for _, arg := range os.Args[1:] {
		f := strings.Split(arg, ",")
		if len(f) != 3 {
			log.Fatal("usage: unchanged ADDRESS,LEVEL,THRESHOLD ...")
		}
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(strings.Join([]string{
			"Include @coraza.conf-recommended",
			"Include @crs-setup.conf.example",
			`SecAction "id:10000001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=` + f[1] + `"`,
			`SecAction "id:10000002,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=` + f[2] + `"`,
			"Include @owasp_crs/*.conf",
			"SecRuleEngine On",
		}, "\n")))
		if err != nil {
			log.Fatal(err)
		}
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("X-Behind-The-Waf", "yes") // as in send.go
			_, _ = io.WriteString(w, "ok\n")
		})
		go func() { failed <- http.ListenAndServe(f[0], txhttp.WrapHandler(waf, app)) }()
	}
	log.Fatal(<-failed)
}
