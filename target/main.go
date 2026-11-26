package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	defaultAddr       = "127.0.0.1:8080"
	maxHeavyMS        = 60000
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 10 * time.Second
)

func handler(maxInflight int) http.Handler {
	return handlerWithPool(newRequestPool(maxInflight))
}

func handlerWithPool(pool *requestPool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api", onlyGet(api))
	mux.HandleFunc("/heavy", onlyGet(heavy))
	return pool.wrap(mux)
}

type poolWaiter struct {
	ready     chan struct{}
	isGranted bool
}

type requestPool struct {
	limit   int
	active  int
	mu      sync.Mutex
	waiters []*poolWaiter
}

func newRequestPool(limit int) *requestPool {
	return &requestPool{limit: limit}
}

func (p *requestPool) acquire(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	if p.limit == 0 {
		return true
	}
	p.mu.Lock()
	if p.active < p.limit && len(p.waiters) == 0 {
		p.active++
		p.mu.Unlock()
		return true
	}
	waiter := &poolWaiter{ready: make(chan struct{})}
	p.waiters = append(p.waiters, waiter)
	p.mu.Unlock()

	select {
	case <-waiter.ready:
		if ctx.Err() != nil {
			p.cancel(waiter)
			return false
		}
		return true
	case <-ctx.Done():
		p.cancel(waiter)
		return false
	}
}

func (p *requestPool) cancel(waiter *poolWaiter) {
	p.mu.Lock()
	if waiter.isGranted {
		if !p.grantNextLocked() {
			p.active--
		}
	} else {
		for i, queued := range p.waiters {
			if queued == waiter {
				copy(p.waiters[i:], p.waiters[i+1:])
				p.waiters[len(p.waiters)-1] = nil
				p.waiters = p.waiters[:len(p.waiters)-1]
				break
			}
		}
	}
	p.mu.Unlock()
}

func (p *requestPool) release() {
	if p.limit == 0 {
		return
	}
	p.mu.Lock()
	if !p.grantNextLocked() {
		p.active--
	}
	p.mu.Unlock()
}

func (p *requestPool) grantNextLocked() bool {
	if len(p.waiters) == 0 {
		return false
	}
	waiter := p.waiters[0]
	p.waiters[0] = nil
	p.waiters = p.waiters[1:]
	waiter.isGranted = true
	close(waiter.ready)
	return true
}

func (p *requestPool) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.acquire(r.Context()) {
			return
		}
		defer p.release()
		next.ServeHTTP(w, r)
	})
}

func onlyGet(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func api(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprint(w, "ok")
}

func heavy(w http.ResponseWriter, r *http.Request) {
	ms, err := parseMS(r.URL.Query().Get("ms"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if ms > 0 {
		timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}
	fmt.Fprint(w, "ok")
}

func parseMS(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	ms, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("ms invalido: %w", err)
	}
	if ms < 0 || ms > maxHeavyMS {
		return 0, fmt.Errorf("ms fora de 0..%d: %d", maxHeavyMS, ms)
	}
	return ms, nil
}

func run(addr string, maxInflight int) error {
	if maxInflight < 0 {
		return fmt.Errorf("max-inflight deve ser maior ou igual a 0: %d", maxInflight)
	}
	srv := &http.Server{Addr: addr, Handler: handler(maxInflight), ReadHeaderTimeout: readHeaderTimeout}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()

	select {
	case err := <-errc:
		return fmt.Errorf("servidor: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("servidor: %w", err)
	}
	return nil
}

func main() {
	addr := flag.String("addr", defaultAddr, "endereco de escuta")
	maxInflight := flag.Int("max-inflight", 0, "limite global de requisicoes simultaneas")
	flag.Parse()
	if err := run(*addr, *maxInflight); err != nil {
		log.Fatal(err)
	}
}
