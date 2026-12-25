// Package redistest is a stand-in for Redis on a local port, for tests: the few
// commands the job store sends, kept in memory, with no expiry.
package redistest

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Server is one stand-in.
type Server struct {
	// URL is what REDIS_URL names it by.
	URL string

	mu     sync.Mutex
	values map[string]string
	lists  map[string][]string
	refuse string
	gates  map[string]*gate
}

type gate struct {
	arrived chan struct{}
	open    chan struct{}
}

// Start serves until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		URL:    "redis://" + l.Addr().String() + "/0",
		values: map[string]string{},
		lists:  map[string][]string{},
		gates:  map[string]*gate{},
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()

	return s
}

// Refuse answers every write of a key with the prefix with an error.
func (s *Server) Refuse(prefix string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = prefix
}

// Hold keeps the answer to every read of key until release is called; arrived
// gets one value for each read that is waiting.
func (s *Server) Hold(key string) (arrived <-chan struct{}, release func()) {
	g := &gate{arrived: make(chan struct{}, 16), open: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gates[key] = g

	return g.arrived, sync.OnceFunc(func() { close(g.open) })
}

func (s *Server) serve(c net.Conn) {
	defer func() { _ = c.Close() }()

	r := bufio.NewReader(c)
	for {
		args, err := command(r)
		if err != nil {
			return
		}
		if _, err := io.WriteString(c, s.answer(args)); err != nil {
			return
		}
	}
}

// command reads one command: an array of bulk strings.
func command(r *bufio.Reader) ([]string, error) {
	n, err := header(r)
	if err != nil {
		return nil, err
	}
	args := make([]string, n)
	for i := range args {
		size, err := header(r)
		if err != nil {
			return nil, err
		}
		b := make([]byte, size+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		args[i] = string(b[:size])
	}

	return args, nil
}

func header(r *bufio.Reader) (int, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return 0, err
	}
	if len(line) < 3 {
		return 0, io.ErrUnexpectedEOF
	}

	return strconv.Atoi(line[1 : len(line)-2])
}

func bulk(v string) string { return "$" + strconv.Itoa(len(v)) + "\r\n" + v + "\r\n" }

func number(n int) string { return ":" + strconv.Itoa(n) + "\r\n" }

func (s *Server) answer(args []string) string {
	name := strings.ToLower(args[0])
	switch name {
	case "ping":
		return "+PONG\r\n"
	case "client", "select":
		return "+OK\r\n"
	case "get":
		return s.get(args[1])
	case "brpop":
		return s.pop(args[1], args[2])
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(args) > 1 && s.refuse != "" && strings.HasPrefix(args[1], s.refuse) {
		return "-ERR refused\r\n"
	}
	switch name {
	case "set":
		if _, ok := s.values[args[1]]; ok && strings.EqualFold(args[len(args)-1], "nx") {
			return "$-1\r\n"
		}
		s.values[args[1]] = args[2]

		return "+OK\r\n"
	case "del":
		_, ok := s.values[args[1]]
		delete(s.values, args[1])
		if ok {
			return number(1)
		}

		return number(0)
	case "lpush":
		s.lists[args[1]] = append([]string{args[2]}, s.lists[args[1]]...)

		return number(len(s.lists[args[1]]))
	}

	// HELLO among them: the client then speaks the older protocol.
	return "-ERR unknown command\r\n"
}

func (s *Server) get(key string) string {
	s.mu.Lock()
	g := s.gates[key]
	s.mu.Unlock()
	if g != nil {
		g.arrived <- struct{}{}
		<-g.open
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[key]
	if !ok {
		return "$-1\r\n"
	}

	return bulk(v)
}

func (s *Server) pop(list, seconds string) string {
	wait, _ := strconv.Atoi(seconds)
	for end := time.Now().Add(time.Duration(wait) * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		if n := len(s.lists[list]); n > 0 {
			v := s.lists[list][n-1]
			s.lists[list] = s.lists[list][:n-1]
			s.mu.Unlock()

			return "*2\r\n" + bulk(list) + bulk(v)
		}
		s.mu.Unlock()
		if time.Now().After(end) {
			return "*-1\r\n"
		}
	}
}
