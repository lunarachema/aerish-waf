package main

// Uploads that claim to be pictures but contain a program for the web server.

import "bytes"

// serverScriptMarkers are long enough (5+ bytes, case-insensitive) that a chance
// hit inside compressed image data is negligible, so they are matched anywhere.
// Each has to start with "<", see namesServerScript.
var serverScriptMarkers = [][]byte{
	[]byte("<?php"),
	[]byte("<%@ page"),
	[]byte("<script language=\"php\""),
	[]byte("<script language='php'"),
}

var phpShortEcho = []byte("<?=")

// imageHasServerScript reports whether an upload that claims to be an image
// carries a server-side script tag.
//
// The 3-byte PHP short echo tag "<?=" occurs by chance in compressed PNG/JPEG
// data (about once per 16 MiB of random bytes, so a multi-MB photo hits it
// roughly 5-20% of the time, and a PNG of 380 KB has been refused for it). For a
// part that starts with a known binary image signature it therefore only counts when it is followed by something PHP can
// actually run: a run of text bytes that ends in "?>" or at the end of the
// file. A polyglot needs exactly that, because PHP prints the binary bytes
// around the tag and stops parsing at "?>". Parts without a binary image
// signature (SVG, text, a forged header) keep the strict any-"<?=" match.
func imageHasServerScript(data []byte) bool {
	return hasServerScript(data, binaryImageSignature(data), true)
}

// longTextRun: so much text in a row after "<?=" is no accident, even when the end of it
// is not in sight.
const longTextRun = 1 << 10

// hasServerScript checks a piece of a picture; last says that nothing follows.
func hasServerScript(data []byte, binary, last bool) bool {
	if namesServerScript(data) {
		return true
	}
	if !binary {
		return bytes.Contains(data, phpShortEcho)
	}
	for pos := 0; pos < len(data); {
		i := bytes.Index(data[pos:], phpShortEcho)
		if i < 0 {
			return false
		}
		start := pos + i + len(phpShortEcho)
		end, runnable := phpShortEchoTail(data, start)
		if runnable && (last || end < len(data) || end-start >= longTextRun) {
			return true
		}
		// Every later "<?=" before end shares the same text run, which has no
		// "?>" and stops at the same non-text byte; skip it (keeps this linear).
		if end < start+1 {
			end = start
		}
		pos = end
	}
	return false
}

// namesServerScript looks for serverScriptMarkers from one "<" to the next. A copy in lower
// case took most of the time of an upload.
func namesServerScript(data []byte) bool {
	for {
		i := bytes.IndexByte(data, '<')
		if i < 0 {
			return false
		}
		data = data[i:]
		for _, marker := range serverScriptMarkers {
			if len(data) >= len(marker) && data[1]|0x20 == marker[1]|0x20 && bytes.EqualFold(data[:len(marker)], marker) {
				return true
			}
		}
		data = data[1:]
	}
}

// phpShortEchoTail scans the text run after a "<?=" tag. It returns where the
// scan stopped and whether the run is runnable PHP: it ends in "?>" or at the
// end of data and holds at least one non-space byte of code.
func phpShortEchoTail(data []byte, start int) (int, bool) {
	code := false
	for j := start; j < len(data); j++ {
		c := data[j]
		if c == '?' && j+1 < len(data) && data[j+1] == '>' {
			return j, code
		}
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		case c >= 0x21 && c <= 0x7e:
			code = true
		default:
			return j, false
		}
	}
	return len(data), code
}

// binaryImageSignature reports whether data starts with the magic bytes of a
// binary raster image format (PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, AVIF/HEIC).
func binaryImageSignature(data []byte) bool {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")),
		bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}),
		bytes.HasPrefix(data, []byte("GIF87a")), bytes.HasPrefix(data, []byte("GIF89a")),
		bytes.HasPrefix(data, []byte("BM")),
		bytes.HasPrefix(data, []byte("II*\x00")), bytes.HasPrefix(data, []byte("MM\x00*")),
		bytes.HasPrefix(data, []byte{0x00, 0x00, 0x01, 0x00}):
		return true
	case len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return true
	case len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")):
		brand := string(data[8:12])
		return brand == "avif" || brand == "avis" || brand == "heic" || brand == "heix" || brand == "mif1" || brand == "msf1"
	}
	return false
}
