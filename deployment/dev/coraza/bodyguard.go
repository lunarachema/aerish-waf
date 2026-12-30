package main

// Reading a request body without letting anything unchecked through.
//
// The body is taken apart by its type into names and values (bodyscan_*.go), and only
// bytes whose content was checked go on to the origin. The first 1 MiB is checked before
// the origin hears of the request. A larger body is checked piece by piece while it is
// sent; when an attack shows up, the rest is withheld and the connection to the origin is
// broken, so the origin never has a complete request.
//
// Limits of the inspection, all in one place:
//
//	firstPart        1 MiB   read before the request goes to the origin
//	laterPart      256 KiB   checked in one go afterwards
//	valueWindow     64 KiB   longer values are checked in pieces that overlap by 1 KiB
//	mostHeld         4 MiB   largest amount in memory for one request
//	jsonDepth          100   deeper JSON is refused (rule 10000030)
//	plainAlone           4   further values of JSON that no rule cares about are checked
//	                         together, see quickrules.go
//	fieldsAlone        300   further values are checked together, 16 KiB at a time, except
//	                         those that look like SQL or HTML
//	mostSuspicious    2000   of those are still checked alone
//	mostForPatches    1000   and in each part those that a virtual patch asks for (vpatchfields.go)
//	queryArguments    1000   more in one address are refused (rule 10000034)
//	mostCookies        250   more in one request are refused (rule 10000038)
//	mostHeld         4 MiB   also the largest gRPC message, see grpc_message.go, and the largest
//	                         JSON that is compared with an API description, see apicontract.go
//
//	fileStart       64 KiB   of each uploaded file is held back for upload_check
//	rawPeek            512   of any other body, before upload_check lets it go on
//
// Contents of uploaded files are not searched for SQL and the like, only for server
// scripts in pictures. Bodies over 64 KiB are checked on at most half of the processors,
// so that they cannot keep small requests waiting (overload.go). A body that breaks off is
// not checked: the origin never has a complete request, whatever is in it.

import (
	"errors"
	"io"
	"log"
	"net/http"
	"runtime/debug"
	"sync"
)

const (
	firstPart      = 1 << 20
	laterPart      = 256 << 10
	valueWindow    = 64 << 10
	valueOverlap   = 1 << 10
	mostHeld       = 4 << 20
	jsonDepth      = 100
	fieldsAlone    = 300
	joinedSize     = 16 << 10
	mostSuspicious = 2000
	queryArguments = 1000
	mostCookies    = 250
)

// bodyScanner takes a body apart. next reads on, puts what it found into the batch and
// returns how many of the bytes read last it has not looked at yet. The error is io.EOF
// at the end of the body.
type bodyScanner interface {
	next(b *fieldBatch) (waiting int, err error)
}

// attackInBody is the error of a body whose rest is withheld from the origin.
type attackInBody struct{ status int }

func (attackInBody) Error() string { return "attack in the request body" }

var (
	errHeldTooMuch = errors.New("the body has no readable structure")
	errBugInReader = errors.New("the body could not be checked")
)

// bodyGuard is the request body as the origin gets it.
type bodyGuard struct {
	src     io.ReadCloser
	uploads *uploadRules            // nil = files are not checked
	scan    bodyScanner             // nil = the rest needs no inspection
	fields  *fieldBatch             // found but not checked yet
	check   func(*fieldBatch) error // the attack inspection
	held    []byte                  // read from the visitor and not yet passed on
	checked int                     // so many bytes of held may go on
	ready   int                     // so many may go on once fields is checked
	srcErr  error                   // how the visitor's body ended
	err     error                   // what the origin's side gets at the end of held
	room    *memoryCharge           // for what is kept here and in the rules (bodymemory.go)
	first   int                     // of that, the fields of the first part, which the rules keep to the end
	sent    bool                    // the origin has everything
	mu      sync.Mutex              // the proxy may still read while the answer is sent
}

// newBodyGuard returns nil when the body is a plain file, which nobody inspects.
func newBodyGuard(r *http.Request, uploads *uploadRules) *bodyGuard {
	g := &bodyGuard{src: r.Body, uploads: uploads, fields: newFieldBatch(), room: chargeFor(r)}
	if uploads != nil {
		g.fields.notes = newFileNotes(uploads, rawNames(r), isLaterPiece(r))
	}
	g.scan = scannerFor(r, g)
	if g.scan == nil {
		r.Body = g.src
		return nil
	}
	return g
}

// visitorSide is the body as the scanner reads it: everything is also kept in held.
type visitorSide struct{ *bodyGuard }

func (v visitorSide) Read(p []byte) (int, error) {
	g := v.bodyGuard
	if g.srcErr != nil {
		return 0, g.srcErr
	}
	if len(g.held)-g.checked > mostHeld {
		return 0, errHeldTooMuch
	}
	n, err := g.src.Read(p)
	g.held = append(g.held, p[:n]...)
	if no := g.room.set(g.memory()); no != nil {
		err = no
	}
	g.srcErr = err
	return n, err
}

// memory is how much this body takes at the moment, as measured with bodies of every type.
func (g *bodyGuard) memory() int {
	n := cap(g.held) + g.first + g.fields.memory()
	if !g.sent {
		n += valueWindow // every scanner has a buffer of this size
	}
	return n
}

// readFirst collects the fields of the first part of the body.
func (g *bodyGuard) readFirst() *fieldBatch {
	for g.scan != nil && len(g.held) < firstPart {
		g.advance()
	}
	return g.fields
}

// brokenOff returns why the visitor's body did not arrive completely; nil = it may still.
func (g *bodyGuard) brokenOff() error {
	if g.srcErr == io.EOF {
		return nil
	}
	return g.srcErr
}

// firstIsClean says that the fields of readFirst were checked.
func (g *bodyGuard) firstIsClean() {
	kept := g.fields.memory()
	g.release()
	g.first = kept - g.fields.memory()
}

func (g *bodyGuard) release() {
	g.checked = g.ready
	g.fields = g.fields.follow()
	g.room.checked()
}

func (g *bodyGuard) advance() {
	waiting, err := g.scan.next(g.fields)
	if err == nil {
		// One byte always waits for the end of the body, where the last things are judged.
		// Messages of a gRPC call have to go on at once.
		if _, call := g.scan.(*grpcScanner); !call {
			waiting = max(waiting, 1)
		}
		if !g.fields.notes.contradicts() {
			g.ready = max(g.ready, len(g.held)-waiting)
		}
		return
	}
	g.scan = nil
	if errors.As(err, new(*unreadError)) {
		g.srcErr = err
	}
	switch {
	case g.brokenOff() != nil:
		return // see Read
	case errors.Is(err, errHeldTooMuch) && g.fields.notes.contradicts():
		// Held back because of a file. Nobody reads the rest, so a name that comes later or
		// stands in an open object can not excuse it any more.
		g.fields.refuse(g.fields.notes.problem())
	case err != io.EOF:
		g.fields.problem(problemMultipart)
	}
	g.fields.notes.end(g.fields)
	g.ready = len(g.held)
	g.err = g.srcErr
}

// Read is called by the proxy, outside the reach of catchPanic: a bug in here must cost one
// request and not the whole engine.
func (g *bodyGuard) Read(p []byte) (n int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() {
		if bug := recover(); bug != nil {
			log.Printf("[aerish-coraza] bug while reading a request body: %v\n%s", bug, debug.Stack())
			g.scan, g.held, g.checked, g.ready, g.err = nil, nil, 0, 0, errBugInReader
			n, err = 0, g.err
		}
	}()
	for g.checked == 0 {
		if g.scan == nil {
			if g.err != nil {
				return 0, g.err
			}
			return g.src.Read(p) // a body that nobody can read, on a site that only watches
		}
		g.advance()
		if err := g.brokenOff(); err != nil {
			// What nobody has checked stays here.
			g.scan, g.held, g.ready, g.err = nil, nil, 0, err
			return 0, err
		}
		if g.scan != nil && !g.fields.empty() && len(g.held) < laterPart {
			continue
		}
		if !g.fields.empty() {
			if err := g.check(g.fields); err != nil {
				g.scan, g.held, g.ready, g.err = nil, nil, 0, err
				return 0, err
			}
		}
		g.release()
	}
	n = copy(p, g.held[:g.checked])
	g.checked -= n
	g.ready -= n
	g.held = append(g.held[:0], g.held[n:]...)
	switch {
	case len(g.held) > 0:
	case g.scan == nil:
		// The origin has everything, but its answer may last for hours.
		g.held, g.fields, g.sent = nil, &fieldBatch{}, true
		_ = g.room.set(g.memory())
	case cap(g.held) > laterPart:
		g.held = nil // the first part was large; the origin may take long for the rest
		_ = g.room.set(g.memory())
	}
	return n, nil
}

func (g *bodyGuard) Close() error { return g.src.Close() }
