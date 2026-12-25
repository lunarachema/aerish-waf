package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Which name belongs to which file. Each honest body has a twin that has to be refused.
func TestNamesBesideFiles(t *testing.T) {
	lab := newUploadLab(t)
	f := samplesOfTricks()
	photo, pdf, zip, iso, exe := base64Of(f["photo"]), base64Of(f["pdf"]), base64Of(f["zip"]), base64Of(f["disk"]), base64Of(f["exe"])
	noise, table := f["noise"][:3000], base64Of([]byte("Nama,Kelas,Nilai\nSiti Aminah,7A,90\nBudi Santoso,7B,85\n"))
	text := base64Of([]byte("Pengumuman libur sekolah pada hari Senin."))
	php := base64Of([]byte("<?php echo 'Halo dunia'; ?>"))
	signed := "https://a.supabase.test/storage/v1/object/sign/siswa/0b5e1c9a/rapor.jpg?token=" + strings.Repeat("aB3dE5gH", 70)
	for title, c := range map[string]struct {
		doc  object
		want bool
	}{
		"address of a stored file":       {object{"name": "rapor.jpg", "file_url": signed}, false},
		"photo as base64 and a zip":      {object{"nama_foto": "siti.jpg", "foto_base64": photo, "berkas": zip}, false},
		"photoData and a zip":            {object{"photoName": "siti.jpg", "photoData": photo, "documents": zip}, false},
		"pdf as base64 and a table":      {object{"filename": "surat.pdf", "file_base64": pdf, "lampiran": table}, false},
		"name with the word base64":      {object{"foto_base64_name": "a.jpg", "foto_base64": photo, "berkas": zip}, false},
		"disk as base64":                 {object{"nama_foto": "siti.jpg", "foto_base64": iso}, true},
		"disk as base64, and a pdf":      {object{"filename": "a.pdf", "file_base64": iso, "lampiran": pdf}, true},
		"address under the name":         {object{"urls": object{"foto.jpg": signed}}, false},
		"the same letters, no address":   {object{"name": "rapor.jpg", "file": base64Of(noise)}, true},
		"photo and a zip":                {object{"nama_foto": "a.jpg", "foto": photo, "berkas": zip}, false},
		"photo and a zip, English":       {object{"photoName": "a.jpg", "photo": photo, "documents": zip}, false},
		"pdf and a table":                {object{"filename": "a.pdf", "type": "application/pdf", "file": pdf, "lampiran": table}, false},
		"the zip has the name":           {object{"nama_foto": "a.jpg", "foto": zip, "berkas": photo}, true},
		"the image has the name":         {object{"filename": "a.jpg", "file": iso, "berkas": photo}, true},
		"photo elsewhere":                {object{"filename": "a.jpg", "file": zip, "x": photo}, true},
		"cover of an attachment":         {object{"image_name": "a.jpg", "attachment_name": "b.zip", "attachment": zip}, false},
		"cover of an attachment, Indon.": {object{"nama_gambar": "a.jpg", "nama_lampiran": "b.csv", "lampiran": table}, false},
		"attachment that is no zip":      {object{"image_name": "a.jpg", "attachment_name": "b.jpg", "attachment": zip}, true},
		"zip as the cover":               {object{"image_name": "a.jpg", "name": "b.zip", "image": zip}, true},
		"zip as the cover, its type":     {object{"image_name": "a.jpg", "type": "application/zip", "data": zip}, true},
		"stored cover and a zip":         {object{"cover": object{"name": "a.jpg", "url": "/a.jpg"}, "file": zip}, false},
		"stored cover and an article":    {object{"cover": object{"name": "a.jpg", "src": "/a.jpg"}, "content": text}, false},
		"no address of a cover":          {object{"cover": object{"name": "a.jpg"}, "file": iso}, true},
		"title about a program":          {object{"judul": "Tugas 3: membuat login.php", "lampiran": zip}, false},
		"title that is a program":        {object{"judul": "login.php", "lampiran": zip}, true},
		"cover_filename and an article":  {object{"cover_filename": "a.jpg", "content": text}, false},
		"cover_filename and a disk":      {object{"cover_filename": "a.jpg", "cover": iso}, true},
		"film and its text":              {object{"filename": "a.mp4", "transcriptFile": text}, false},
		"photo and its features":         {object{"nama_foto": "siti.jpg", "image_embeddings": base64Of(noise)}, false},
		"packed state of a page":         {object{"filename": "a.png", "file": base64Of(f["png"]), "state": base64Of(f["gz"])}, false},
		"packed file":                    {object{"filename": "a.png", "file": base64Of(f["gz"])}, true},
		"typed name, degree":             {object{"nama_file": "Ijazah Siti Aminah, S.Pd.", "file": pdf}, false},
		"typed name, company":            {object{"filename": "Surat Keterangan PT Maju Jaya Tbk.", "file": pdf}, false},
		"dot behind a program":           {object{"filename": "a.php.", "file": pdf}, true},
		"program of a pupil":             {object{"language_id": 68, "source_code": php}, false},
		"script of a pupil":              {object{"language_id": 71, "source_code": base64Of([]byte("#!/usr/bin/env python3\nprint('Halo')\n"))}, false},
		"such a program with a name":     {object{"filename": "foto.jpg", "source_code": php}, true},
		"such a program in a photo":      {object{"foto": php}, true},
		"exe of a pupil":                 {object{"source_code": exe}, true},
	} {
		if no := lab.decision("any.test", "POST", "/simpan", jsonType, jsonOf(c.doc)); (no != nil) != c.want {
			t.Errorf("%s: %+v", title, no)
		}
	}
	form := func(pairs ...string) string {
		var parts []string
		for i := 0; i < len(pairs); i += 2 {
			parts = append(parts, url.QueryEscape(pairs[i])+"="+url.QueryEscape(pairs[i+1]))
		}
		return strings.Join(parts, "&")
	}
	for title, c := range map[string]struct {
		body string
		want bool
	}{
		"old photo and a new zip":       {form("f[0][filename]", "a.jpg", "f[0][id]", "7", "f[1][filename]", "b.zip", "f[1][data]", zip), false},
		"disk in the second row":        {form("f[0][filename]", "a.iso", "f[0][id]", "7", "f[1][filename]", "b.jpg", "f[1][data]", iso), true},
		"numbers at the end":            {form("filename[0]", "a.jpg", "filename[1]", "b.zip", "data[1]", zip), false},
		"numbers at the end, disk":      {form("filename[0]", "a.iso", "filename[1]", "b.jpg", "data[1]", iso), true},
		"list without numbers":          {form("nama_file[]", "a.jpg", "nama_file[]", "b.zip", "file[]", "", "file[]", zip), false},
		"list without numbers, no zip":  {form("nama_file[]", "a.jpg", "nama_file[]", "b.png", "file[]", "", "file[]", zip), true},
		"name twice":                    {form("filename", "a.zip", "filename", "a.jpg", "file", zip), true},
		"more rows than are remembered": {manyRows(30, photo) + "&" + form("f[31][filename]", "a.jpg", "f[31][data]", iso), true},
		"list in a row":                 {form("produk[3][filename]", "a.jpg", "produk[3][images][0]", zip), true},
		"list in a row, field":          {form("nama_foto[1]", "a.jpg", "foto[1][base64]", zip), true},
		"list in a row, other field":    {form("files[0][filename]", "a.jpg", "data[0]", zip), true},
		"list in the second row":        {form("p[0][filename]", "a.jpg", "p[0][file][0]", photo, "p[1][filename]", "b.jpg", "p[1][file][0]", zip), true},
		"list in a row, honest":         {form("p[1][filename]", "a.jpg", "p[1][file][0]", photo, "p[10][filename]", "b.zip", "p[10][file][0]", zip), false},
		"stored name around a new file": {form("s[0][filename]", "a.jpg", "s[0][berkas][0][filename]", "b.zip", "s[0][berkas][0][data]", zip), false},
		"11 photos and a table":         {photoRows(11, photo) + "&" + form("f[11][name]", "nilai.csv", "f[11][type]", "text/csv", "f[11][data]", table), false},
		"25 photos and a zip":           {photoRows(25, photo) + "&" + form("f[25][name]", "b.zip", "f[25][type]", "application/zip", "f[25][data]", zip), false},
		"25 photos and a false one":     {photoRows(25, photo) + "&" + form("f[25][name]", "b.jpg", "f[25][type]", "image/jpeg", "f[25][data]", zip), true},
		"many honest rows":              {manyRows(60, photo) + "&" + form("f[61][filename]", "a.jpg", "f[61][data]", photo), false},
	} {
		if no := lab.decision("any.test", "POST", "/simpan", formType, []byte(c.body)); (no != nil) != c.want {
			t.Errorf("%s: %+v", title, no)
		}
	}
}

// Parts without a name of their own take it from the field of their row.
func TestNamelessPartsInRows(t *testing.T) {
	lab := newUploadLab(t)
	f := samplesOfTricks()
	for _, c := range []struct {
		name string
		file []byte
		want bool
	}{{"b.zip", f["zip"], false}, {"b.jpg", f["zip"], true}, {"b.jpg", f["photo"], false}} {
		blob := "; filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n"
		head := "--b0undary\r\nContent-Disposition: form-data; name="
		body := head + "\"f[0][filename]\"\r\n\r\na.jpg\r\n" + head + "\"f[0][file]\"" + blob + string(f["photo"]) + "\r\n" +
			head + "\"f[1][filename]\"\r\n\r\n" + c.name + "\r\n" + head + "\"f[1][file]\"" + blob + string(c.file) + "\r\n--b0undary--\r\n"
		if no := lab.decision("any.test", "POST", "/simpan", multipartType, []byte(body)); (no != nil) != c.want {
			t.Errorf("%s: %+v", c.name, no)
		}
	}
}

// A form of thousands of names and files is not compared anew after each of them.
func TestCostOfManyNamesAndFiles(t *testing.T) {
	var b strings.Builder
	table := base64Of([]byte("Nama,Kelas,Nilai\nSiti Aminah,7A,90\nBudi Santoso,7B,85\n"))
	for i := 0; b.Len() < 2<<20; i++ {
		n := strconv.Itoa(i)
		b.WriteString("--b0undary\r\nContent-Disposition: form-data; name=\"nama_file" + n + "\"\r\n\r\na" + n + ".csv\r\n")
		b.WriteString("--b0undary\r\nContent-Disposition: form-data; name=\"file" + n + "\"\r\n\r\n" + table + "\r\n")
	}
	body := b.String() + "--b0undary--\r\n"
	read := func(rules *uploadRules) time.Duration {
		best := time.Hour
		for range 3 {
			r := httptest.NewRequest("POST", "http://a.test/", strings.NewReader(body))
			r.Header.Set("Content-Type", multipartType)
			g := newBodyGuard(r, rules)
			g.check = func(*fieldBatch) error { return nil }
			start := time.Now()
			if n, err := io.Copy(io.Discard, g); n != int64(len(body)) || err != nil {
				t.Fatalf("%d of %d bytes, %v", n, len(body), err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	without, with := read(nil), read(&uploadRules{block: true})
	t.Logf("%v, and %v without the check", with, without)
	if with > 6*without+50*time.Millisecond {
		t.Errorf("%v, and %v without the check", with, without)
	}
}

// photoRows are rows of a form with a photo in each.
func photoRows(n int, photo string) string {
	var b strings.Builder
	for i := range n {
		row := "&f[" + strconv.Itoa(i) + "]"
		b.WriteString(row + "[name]=a.jpg" + row + "[type]=image/jpeg" + row + "[data]=" + url.QueryEscape(photo))
	}
	return b.String()[1:]
}

// manyRows are rows of a form with names of many kinds.
func manyRows(n int, file string) string {
	var b strings.Builder
	exts := strings.Fields("jpg png pdf zip docx xlsx csv mp3 mp4 gif")
	for i := range n {
		row := "&f[" + strconv.Itoa(i) + "]"
		b.WriteString(row + "[filename]=a." + exts[i%len(exts)])
		if i%len(exts) == 0 {
			b.WriteString(row + "[data]=" + url.QueryEscape(file))
		}
	}
	return b.String()[1:]
}

// The number of a piece can come behind the piece, in a header, or in JSON.
func TestPiecesOfFiles(t *testing.T) {
	lab := newUploadLab(t)
	f := samplesOfTricks()
	const octets = "application/octet-stream"
	field := func(name, value string) string {
		return partOf(`Content-Disposition: form-data; name="`+name+`"`, value)
	}
	file := func(name string, b []byte) string {
		return filePart(`Content-Disposition: form-data; name="file"; filename="`+name+`"`, octets, b)
	}
	piece := bytes.Repeat(f["noise"], 5<<20/len(f["noise"])+1)[:5<<20]
	for title, c := range map[string]struct {
		body string
		want bool
	}{
		"number behind the piece":     {file("a.jpg", f["noise"]) + field("chunkIndex", "1"), false},
		"number in JSON behind it":    {file("a.pdf", f["noise"]) + field("metadata", `{"ChunkIndex":1}`), false},
		"piece of 5 MiB":              {file("a.zip", piece) + field("partIndex", "3"), false},
		"first piece":                 {file("a.jpg", f["noise"]) + field("chunkIndex", "0"), true},
		"no number":                   {file("a.jpg", f["noise"]) + field("kelas", "1"), true},
		"no number, 5 MiB":            {file("a.zip", piece) + field("kelas", "3"), true},
		"exe with a number behind it": {file("a.jpg", f["exe"]) + field("chunkIndex", "1"), true},
		"ps1 with a number behind it": {file("a.jpg", f["ps1"]) + field("chunkIndex", "1"), true},
	} {
		body := []byte(c.body + "--b0undary--\r\n")
		if no := lab.decision("any.test", "POST", "/upload", multipartType, body); (no != nil) != c.want {
			t.Errorf("%s: %+v", title, no)
		}
		if got := lab.send("any.test", "POST", "/upload", multipartType, body); (got != 200) != c.want {
			t.Errorf("%s: status %d", title, got)
		}
	}
	for title, c := range map[string]struct {
		name, value string
		want        bool
	}{
		"index": {"X-Chunk-Index", "1", false}, "part": {"X-Part-Number", "2", false}, "byte": {"X-Start-Byte", "65536", false},
		"first": {"X-Chunk-Index", "0", true}, "other header": {"X-Kelas", "1", true},
	} {
		if no := lab.decision("any.test", "POST", "/upload", octets, f["noise"], "X-File-Name", "a.jpg", c.name, c.value); (no != nil) != c.want {
			t.Errorf("header, %s: %+v", title, no)
		}
	}
	large := `{"fileName":"a.jpg","chunkIndex":2,"data":"data:image/jpeg;base64,` + base64Of(piece[:300<<10]) + `"}`
	if no := lab.decision("any.test", "POST", "/upload", formType, []byte(large)); no != nil {
		t.Errorf("JSON with the type of a form: %+v", *no)
	}
	data := base64Of(f["noise"][:3000])
	for _, key := range []string{"chunkIndex", "currentChunkIndex", "chunkId", "segmentIndex", "blockIndex", "startByte", "byteOffset", "chunkOffset"} {
		for _, start := range []string{"", "data:image/jpeg;base64,", "data:application/octet-stream;base64,"} {
			for number, want := range map[string]bool{"0": true, "2": false} {
				before := `{"fileName":"a.jpg","` + key + `":` + number + `,"data":"` + start + data + `"}`
				behind := `{"fileName":"a.jpg","data":"` + start + data + `","` + key + `":"` + number + `"}`
				for _, body := range []string{before, behind} {
					if no := lab.decision("any.test", "POST", "/upload", jsonType, []byte(body)); (no != nil) != want {
						t.Errorf("%.90s..., %s %s: %+v", body, key, number, no)
					}
				}
			}
		}
	}
}

// Honest parts and bodies that the check read wrongly.
func TestHonestPartsAndBodies(t *testing.T) {
	lab := newUploadLab(t)
	f := samplesOfTricks()
	field := func(name, value string) string {
		return partOf(`Content-Disposition: form-data; name="`+name+`"`, value)
	}
	const octets, blob = "application/octet-stream", `Content-Disposition: form-data; name="file"; filename="blob"`
	page := func(text string) []byte {
		return []byte("%PDF-1.3\n3 0 obj\n<</Type /Page>>\nendobj\n4 0 obj\n<</Length 60>>\nstream\nBT 31.19 794.57 Td (" + text + ") Tj ET\nendstream\nendobj\n")
	}
	for title, c := range map[string]struct {
		parts string
		want  bool
	}{
		"nameless photo as data:":     {field("filename", "a.jpg") + filePart(blob, octets, []byte("data:image/jpeg;base64,"+base64Of(f["photo"]))), false},
		"nameless script as data:":    {field("filename", "a.jpg") + filePart(blob, octets, []byte("data:image/jpeg;base64,"+base64Of(f["ps1"]))), true},
		"field with the type":         {filePart(`Content-Disposition: form-data; name="nama"`, octets, []byte("Siti Aminah dari kelas 7A")) + field("nama_foto", "a.jpg") + filePart(`Content-Disposition: form-data; name="foto"; filename="a.jpg"`, "image/jpeg", f["photo"]), false},
		"script with the type":        {filePart(`Content-Disposition: form-data; name="x"`, octets, f["ps1"]) + field("nama_foto", "a.jpg"), true},
		"state of a page":             {field("title", "foto.jpg") + field("javax.faces.ViewState", base64Of(f["gz"])), false},
		"pdf with a word like a tool": {filePart(`Content-Disposition: form-data; name="f"; filename="a.pdf"`, "application/pdf", page("Rapat pengurus IRM hari Senin")), false},
		"pdf about the command line":  {filePart(`Content-Disposition: form-data; name="f"; filename="a.pdf"`, "application/pdf", page(`Ketik cmd /c dir, lalu lihat $env:PATH \(jalur\)`)), false},
		"script with the pdf mark":    {filePart(`Content-Disposition: form-data; name="f"; filename="a.pdf"`, "application/pdf", append([]byte("%PDF-1.3\n3 0 obj\n"), f["ps1"]...)), true},
	} {
		if no := lab.decision("any.test", "POST", "/upload", multipartType, []byte(c.parts+"--b0undary--\r\n")); (no != nil) != c.want {
			t.Errorf("%s: %+v", title, no)
		}
	}
	if no := lab.decision("any.test", "POST", "/upload", "image/jpeg", f["photo"], "X-File-Name", "Diskon 50%12.12.jpg"); no != nil {
		t.Errorf("percent sign in a header: %+v", *no)
	}
	// Files in XML are not looked for, however long it is and whatever type it says.
	address := "data:image/jpeg;base64," + base64Of(f["zip"])
	for _, size := range []int{1, 100 << 10, 1000 << 10, 2000 << 10} {
		body := []byte(`<?xml version="1.0"?><a><t>` + strings.Repeat("rapat ", size/6) + `</t><img>` + address + `</img></a>`)
		for _, contentType := range []string{"application/xml", ""} {
			if no := lab.decision("any.test", "POST", "/simpan", contentType, body); no != nil {
				t.Errorf("XML of %d bytes, type %q: %+v", len(body), contentType, *no)
			}
		}
	}
	// A mark is found wherever a long value is cut.
	for n := valueWindow - 60; n < valueWindow+20; n++ {
		body := `{"isi":"` + strings.Repeat("a", n) + `<img src='` + address + `'>` + strings.Repeat("b", 3000) + `"}`
		if no := lab.decision("any.test", "POST", "/simpan", jsonType, []byte(body)); no == nil {
			t.Fatalf("not found behind %d letters", n)
		}
	}
}

// While a body is held back because of a file, the other rules must not lose its rest.
func TestRestOfHeldBodyIsNeverPassedUnchecked(t *testing.T) {
	lab := newUploadLab(t)
	const attack = "1' UNION SELECT username, password FROM users WHERE '1'='1"
	text := base64Of([]byte("Pengumuman libur sekolah pada hari Senin."))
	field := func(name, value string) string {
		return partOf(`Content-Disposition: form-data; name="`+name+`"`, value)
	}
	for _, size := range []int{1 << 20, 3 << 20, 5 << 20} {
		filler := strings.Repeat("rapat wali murid ", size/17)
		form := field("name", "foto.jpg") + field("data", text) + field("meta", `{"filename":"catatan.txt","ket":"`+filler+`"}`)
		list := `[{"file":"` + base64Of([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")) + `"},{"file":"` + base64Of(samplesOfTricks()["photo"]) + `","ket":"` + filler + `","q":"` + attack + `"}]`
		for _, host := range []string{"off.test", "watch.test", "any.test"} {
			if got := lab.send(host, "POST", "/simpan", multipartType, []byte(form+field("q", attack)+"--b0undary--\r\n")); got != 403 {
				t.Errorf("form of %d MiB at %s: status %d", size>>20, host, got)
			}
			if got := lab.send(host, "POST", "/simpan?filename=foto.jpg", jsonType, []byte(list)); got != 403 {
				t.Errorf("JSON of %d MiB at %s: status %d", size>>20, host, got)
			}
		}
	}
}

// A bug of ours is no fault of the visitor, and one gRPC call must not end the others.
func TestBugsWhileReadingAreOurs(t *testing.T) {
	g := &grpcGuard{} // without a source it panics
	for range 2 {
		if n, err := g.Read(make([]byte, 10)); n != 0 || !errors.Is(err, errBugInReader) {
			t.Errorf("%d bytes, %v", n, err)
		}
	}
	a := &originAttempt{body: &clientBody{err: errBugInReader}}
	var fault *clientFault
	if err := a.clientFault(httptest.NewRequest("POST", "http://a.test/", nil), io.EOF); !errors.As(err, &fault) || fault.status != 500 {
		t.Errorf("%+v", err)
	}
}

// Messages of a gRPC call are not searched for files, so nothing about them may add up.
func TestMessagesLeaveNoNotes(t *testing.T) {
	body := bytes.Repeat(grpcFrame([]byte(strings.Repeat("{", 100))), 1000)
	r := httptest.NewRequest("POST", "http://a.test/shop.Cart/x", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/grpc-web; type=json")
	q := &reqInfo{site: &siteHandler{proxy: &routedProxy{}}}
	q.routed = routeChoice{by: q.site.proxy.(*routedProxy), route: &compiledRoute{grpc: true}}
	g := newBodyGuard(r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, q)), &uploadRules{})
	if _, messages := g.scan.(*grpcScanner); !messages {
		t.Fatalf("read as %T", g.scan)
	}
	g.check = func(b *fieldBatch) error {
		if b.notes != nil {
			t.Fatalf("%d objects are open", len(b.notes.levels))
		}
		return nil
	}
	if n, err := io.Copy(io.Discard, g); n != int64(len(body)) || err != nil {
		t.Errorf("%d of %d bytes, %v", n, len(body), err)
	}
}
