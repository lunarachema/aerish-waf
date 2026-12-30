package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fillingFields are small honest fields in front of an attack, more than the rules see one by one.
func fillingFields(kind string, n int) string {
	var out strings.Builder
	for i := range n {
		switch kind {
		case formType:
			fmt.Fprintf(&out, "p%d=nilai+%d&", i, i)
		case jsonType:
			fmt.Fprintf(&out, `"p%d":"nilai biasa %d",`, i, i)
		default:
			out.WriteString(textField(fmt.Sprintf("p%d", i), fmt.Sprintf("nilai %d", i)))
		}
	}
	return out.String()
}

// The attack does not get past a patch by hiding behind other fields.
func TestVirtualPatchesBehindManyFields(t *testing.T) {
	sharp := strings.Repeat("\xdf", 30)
	nested := "a" + strings.Repeat("[a]", 24)
	for _, c := range []struct{ name, patch, contentType, attack string }{
		{"form", "10064", formType, "_method=" + strings.Repeat("%DF", 30)},
		{"multipart", "10064", multipartType, partOf(`Content-Disposition: form-data; name="_method"`, sharp)},
		{"part of a chain", "10067", multipartType, partOf(`Content-Disposition: form-data; name="a"; name="_method"`, sharp)},
		{"name", "10062", formType, nested + "=1"},
	} {
		for _, n := range []int{0, 350, 1500} {
			many := fillingFields(c.contentType, n)
			end := ""
			if c.contentType == multipartType {
				end = formEnd
			}
			res := patchCase{contentType: c.contentType, body: many + c.attack + end}.run(t, "block")
			if !res.Blocked || !strings.Contains(patchOf(res), c.patch) {
				t.Errorf("%s behind %d fields: %+v", c.name, n, res)
			}
			if res := (patchCase{contentType: c.contentType, body: many + end}).run(t, "block"); n > 0 && res.Blocked {
				t.Errorf("%s, only the %d fields: %+v", c.name, n, res)
			}
		}
	}
}

// Whatever a rule asks, the answer is the same with other fields around the one it is about.
func TestPatchesOfEveryKindBehindManyFields(t *testing.T) {
	rule := func(target, operator, more string) string {
		return `SecRule ` + target + ` "` + operator + `" "id:10070,phase:2,deny,status:403,log,t:none` + more + `,msg:'x (CVE-2026-1)',tag:'aerish-vpatch',tag:'attack-generic'`
	}
	for _, c := range []struct{ rules, attack, honest string }{
		{rule("ARGS_POST:json.cmd", "@streq lampu hijau", "") + `"`, `"cmd":"lampu hijau"`, `"cmd":"lampu merah"`},
		{rule("ARGS:/^json\\.c.d$/", "@rx ^lampu$", "") + `"`, `"CMD":"lampu"`, `"cmd":"lampu merah"`},
		{rule("ARGS_POST", "@streq lampu hijau", "") + `"`, `"x":"lampu hijau"`, `"x":"lampu hijau besar"`},
		{rule("ARGS_POST|!ARGS_POST:/^aerish\\.joined/", "!@rx ^[a-z0-9 ]+$", "") + `"`, `"x":"Lampu"`, `"x":"lampu"`},
		{rule("ARGS_POST:json.id", "!@rx ^[0-9]+$", "") + `"`, `"id":"satu"`, `"id":"1"`},
		{rule("ARGS_POST:json.x", "@endsWith hijau", ",t:lowercase") + `"`, `"x":"lampu HIJAU"`, `"x":"hijau lampu"`},
		{rule("ARGS_POST:json.x", "@beginsWith lampu", ",t:trim") + `"`, `"x":" lampu"`, `"x":"satu lampu"`},
		{rule("ARGS_POST:json.x", "@within satu dua", "") + `"`, `"x":"dua"`, `"x":"tiga"`},
		{rule("ARGS_POST_NAMES", "@rx ^json\\.zz\\.kunci$", "") + `"`, `"zz":{"kunci":"a"}`, `"zz":{"pintu":"a"}`},
		{rule("REQUEST_METHOD", "@streq POST", ",chain") + "\"\n" + `SecRule ARGS_POST:json.cmd "@contains hijau" "t:none"`, `"cmd":"lampu hijau"`, `"cmd":"lampu"`},
		{rule("ARGS_POST:json.size", "@gt 1000", "") + `"`, `"size":5,"size":5000`, `"size":5,"size":50`},
	} {
		if _, err := readPatches(c.rules); err != nil {
			t.Fatal(err)
		}
		waf, err := compileSiteWAF(siteDirectives(site{Mode: "block"}, "standard", "", c.rules))
		if err != nil {
			t.Fatal(err)
		}
		sh := &siteHandler{}
		sh.rules.Store(&liveRules{waf: waf})
		for _, n := range []int{0, 20, 350} {
			for _, field := range []string{c.attack, c.honest} {
				body := "{" + fillingFields(jsonType, n) + field + "}"
				r := httptest.NewRequest("POST", "http://"+crsTestHost+"/app", strings.NewReader(body))
				r.Header = http.Header{"User-Agent": {browserAgent}, "Accept": {"*/*"}, "Content-Type": {jsonType}, "Content-Length": {itoa(len(body))}}
				res := sh.inspect(&originThatReads{}, httptest.NewRecorder(), r, "patch")
				if res.Blocked != (field == c.attack) {
					t.Errorf("%d fields and %s with %s: %+v", n, field, c.rules, res)
				}
			}
		}
		closeRules(waf)
	}
}

// A body cannot fill the rules with fields that a patch asks for, nor hide one behind them.
func TestPatchFieldsAreBounded(t *testing.T) {
	const rules = `SecRule ARGS_POST:n "@gt 1000" "id:10070,phase:2"` + "\n" + `SecRule ARGS_POST:n "@streq x" "id:10071,phase:2"`
	b := newFieldBatch()
	b.known.patches = patchFieldsOf(rules)
	for i := range 3 * mostForPatches {
		b.add("n", "n", itoa(i))
	}
	if n := len(b.args); n > fieldsAlone+mostPatchGuesses {
		t.Errorf("%d fields", n)
	}
	before := len(b.args)
	if b.add("n", "n", "x"); len(b.args) != before+1 || b.args[before].value != "x" {
		t.Error("what a patch looks for was hidden behind guesses")
	}
	if patchFieldsOf(`SecRule REQUEST_HEADERS:X "@rx a" "id:10070"`) != nil {
		t.Error("there is nothing to look for in a body")
	}
}

func BenchmarkPatchFields(b *testing.B) {
	content, err := os.ReadFile(filepath.Join("..", "..", "local", "waf", patchFileName))
	if err != nil {
		b.Fatal(err)
	}
	p := patchFieldsOf(string(content))
	names := []string{"json.items.price", "json.items.description", "email", "data[tt_content][7][header]"}
	batch := newFieldBatch()
	batch.known.patches = p
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		batch.wantedByPatch(names[i%len(names)], names[i%len(names)], "Lampu meja kayu jati", i%64 == 0)
	}
}

// The same in a message of a WebSocket, where the fields before it can be in earlier messages, and
// for a chain whose first part does not look at the message.
func TestVirtualPatchesInMessages(t *testing.T) {
	const more = `,phase:2,deny,status:403,log,t:none,msg:'x (CVE-2026-1)',tag:'aerish-vpatch',tag:'attack-generic'`
	patchFolder(t, `SecRule ARGS_POST:json.cmd "@rx ^lampu hijau$" "id:10070`+more+`"`+"\n"+
		`SecRule REQUEST_URI "@beginsWith /ws" "id:10071`+more+`,chain"`+"\n"+`SecRule ARGS_POST:json.warna "@streq biru laut" "t:none"`)
	for name, messages := range map[string][]string{
		"alone":             {`{"cmd":"lampu hijau"}`},
		"many fields":       {"{" + fillingFields(jsonType, 350) + `"cmd":"lampu hijau"}`},
		"many messages":     {"{" + fillingFields(jsonType, 200) + `"a":"b"}`, `{"x":[` + strings.Repeat(`"lampu taman",`, 5) + `"b"]}`, "{" + strings.ReplaceAll(fillingFields(jsonType, 200), `"p`, `"r`) + `"cmd":"lampu hijau"}`},
		"chain":             {`{"warna":"biru laut"}`},
		"chain, many":       {"{" + fillingFields(jsonType, 350) + `"warna":"biru laut"}`},
		"nothing":           {`{"cmd":"lampu merah","warna":"biru muda"}`},
		"nothing with many": {"{" + fillingFields(jsonType, 350) + `"cmd":"lampu merah","warna":"biru muda"}`},
	} {
		t.Run(name, func(t *testing.T) {
			lab := startSocketLab(t, &socketApp{}, site{WebSocket: inspecting("block")})
			v := lab.open()
			for i, m := range messages {
				v.send(wireText(m))
				if i < len(messages)-1 || strings.HasPrefix(name, "nothing") {
					v.expect(1, strings.ToUpper(m))
				}
			}
			if strings.HasPrefix(name, "nothing") {
				v.send(wire(true, 8, "\x03\xe8"))
				return
			}
			v.expectClose(1008)
		})
	}
}

// And in a message of a gRPC call.
func TestVirtualPatchesInCalls(t *testing.T) {
	patchFolder(t, `SecRule ARGS_POST "@streq lampu hijau" "id:10070,phase:2,deny,status:403,log,t:none,msg:'x (CVE-2026-1)',tag:'aerish-vpatch',tag:'attack-generic'"`)
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	var many []byte
	for i := range 350 {
		many = append(many, grpcText(1, fmt.Sprintf("lampu nomor %d", i))...)
	}
	if r := lab.call("/shop.Cart/Sum", nil, append(many[:len(many):len(many)], grpcText(1, "lampu merah")...)); r.status != "0" {
		t.Errorf("honest: %+v", r)
	}
	if r := lab.call("/shop.Cart/Sum", nil, append(many, grpcText(1, "lampu hijau")...)); r.status != "7" {
		t.Errorf("behind other texts: %+v", r)
	}
}

// A patch with an operator that quickrules.go does not know makes no other field dearer: harmless
// values are still checked together.
func TestPatchLeavesOtherFieldsTogether(t *testing.T) {
	waf, err := compileSiteWAF(siteDirectives(site{Mode: "block"}, "standard", "",
		`SecRule ARGS_POST:json.cmd "@streq lampu" "id:10070,phase:2,deny,log,msg:'x (CVE-2026-1)',tag:'aerish-vpatch',tag:'attack-generic'"`))
	if err != nil {
		t.Fatal(err)
	}
	defer closeRules(waf)
	b := fieldBatchFor(waf)
	for i := range 100 {
		b.add("json.p"+itoa(i), "json.p"+itoa(i), "nilai biasa")
	}
	b.add("json.cmd", "json.cmd", "lampu")
	waf.(*siteWAF).joinSilent(b, nil)
	alone := slices.ContainsFunc(b.args, func(a field) bool { return a.name == "json.cmd" && a.value == "lampu" })
	if len(b.args) > plainAlone+3 || !alone {
		t.Errorf("%d fields, the one of the patch alone: %v", len(b.args), alone)
	}
}
