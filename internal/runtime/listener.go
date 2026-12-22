package runtime

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// Listener publishes a bound replacement before draining the former server.
// ErrServerClosed from a retired server never terminates the host process.
type Listener struct {
	mu      sync.Mutex
	handler http.Handler
	server  *http.Server
	servers map[*http.Server]struct{}
	Errors  chan error
	closed  bool
}

func NewListener() *Listener {
	return &Listener{servers: make(map[*http.Server]struct{}), Errors: make(chan error, 1)}
}

func (l *Listener) SetHandler(handler http.Handler) { l.mu.Lock(); l.handler = handler; l.mu.Unlock() }

func (l *Listener) Prepare(addr string) (func(), func(), error) {
	conn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	server := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		handler := l.handler
		l.mu.Unlock()
		handler.ServeHTTP(w, r)
	})
	activate := func() {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			conn.Close()
			return
		}
		old := l.server
		l.server = server
		l.servers[server] = struct{}{}
		l.mu.Unlock()
		go func() {
			err := server.Serve(conn)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				select {
				case l.Errors <- err:
				default:
				}
			}
			l.mu.Lock()
			delete(l.servers, server)
			l.mu.Unlock()
		}()
		if old != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_ = old.Shutdown(ctx)
				_ = old.Close()
			}()
		}
	}
	return activate, func() { _ = conn.Close() }, nil
}

func (l *Listener) Close() {
	l.mu.Lock()
	l.closed = true
	servers := make([]*http.Server, 0, len(l.servers))
	for server := range l.servers {
		servers = append(servers, server)
	}
	l.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, server := range servers {
		wg.Add(1)
		go func(srv *http.Server) {
			defer wg.Done()
			if err := srv.Shutdown(ctx); err != nil {
				_ = srv.Close()
			}
		}(server)
	}
	wg.Wait()
}
