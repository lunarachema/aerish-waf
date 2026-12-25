// A tiny application behind the WAF for tests/engine/run.sh. Everything it receives is
// also written byte for byte to a file, so a test can see what the WAF really sent.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
)

type recorder struct {
	net.Listener
	out io.Writer
}

type recordedConn struct {
	net.Conn
	out io.Writer
}

func (l recorder) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return recordedConn{c, l.out}, nil
}

func (c recordedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	_, _ = c.out.Write(p[:n])
	return n, err
}

func main() { // origin <address> <file>
	f, err := os.Create(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "origin answered %s %s\n", r.Method, r.URL.Path)
	})
	log.Fatal(http.Serve(recorder{l, f}, nil))
}
