package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/sagearbor/personhood/pkg/firestoreclient"
	"github.com/sagearbor/personhood/pkg/redisclient"
)

// In-process stand-ins for Redis and the Firestore REST API, so the session
// stores' serialization can be tested without live services. They keep
// values as opaque bytes and implement only what pkg/redisclient and
// pkg/firestoreclient send for Set/Get/Del (no TTL enforcement: the stores
// check ExpiresAt themselves). The TestIntegration_* tests remain the check
// against the real backends.

// newFakeRedis starts a minimal RESP server (SET [PX], GET, DEL, PING) and
// returns a client for it.
func newFakeRedis(t *testing.T) *redisclient.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake redis listen: %v", err)
	}
	var mu sync.Mutex
	data := map[string]string{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeRedisConn(conn, &mu, data)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return redisclient.New(ln.Addr().String())
}

func serveFakeRedisConn(conn net.Conn, mu *sync.Mutex, data map[string]string) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		args, err := readRESPCommand(r)
		if err != nil {
			return
		}
		var reply string
		mu.Lock()
		switch strings.ToUpper(args[0]) {
		case "PING":
			reply = "+PONG\r\n"
		case "SET":
			data[args[1]] = args[2]
			reply = "+OK\r\n"
		case "GET":
			if v, ok := data[args[1]]; ok {
				reply = fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
			} else {
				reply = "$-1\r\n"
			}
		case "DEL":
			n := 0
			for _, k := range args[1:] {
				if _, ok := data[k]; ok {
					delete(data, k)
					n++
				}
			}
			reply = fmt.Sprintf(":%d\r\n", n)
		default:
			reply = "-ERR fake redis: unsupported command\r\n"
		}
		mu.Unlock()
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

// readRESPCommand reads one RESP array of bulk strings.
func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("fake redis: want array, got %q", line)
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil || n < 1 {
		return nil, fmt.Errorf("fake redis: bad array header %q", line)
	}
	args := make([]string, n)
	for i := range args {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(hdr, "$")))
		if err != nil || size < 0 {
			return nil, fmt.Errorf("fake redis: bad bulk header %q", hdr)
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:size])
	}
	return args, nil
}

// newFakeFirestore serves the document GET / PATCH / DELETE calls of the
// Firestore REST API from memory and returns a client pointed at it (via
// FIRESTORE_EMULATOR_HOST, the client's documented emulator hook).
func newFakeFirestore(t *testing.T) *firestoreclient.Client {
	t.Helper()
	var mu sync.Mutex
	docs := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := r.URL.Path
		switch r.Method {
		case http.MethodPatch:
			body, err := io.ReadAll(r.Body)
			if err != nil || !json.Valid(body) {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			docs[path] = body
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case http.MethodGet:
			body, ok := docs[path]
			if !ok {
				http.Error(w, `{"error":{"code":404}}`, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case http.MethodDelete:
			delete(docs, path)
			_, _ = w.Write([]byte("{}"))
		default:
			http.Error(w, "fake firestore: unsupported", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("FIRESTORE_EMULATOR_HOST", strings.TrimPrefix(srv.URL, "http://"))
	c, err := firestoreclient.New("personhood-fake")
	if err != nil {
		t.Fatalf("firestoreclient.New: %v", err)
	}
	return c
}
