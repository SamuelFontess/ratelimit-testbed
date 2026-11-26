package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

const (
	heavyWait   = 50 * time.Millisecond
	longWaitMS  = "5000"
	cancelBound = 2 * time.Second
	okBody      = "ok"
)

func serve(t *testing.T, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler(0).ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestAPI(t *testing.T) {
	rec := serve(t, http.MethodGet, "/api")
	if rec.Code != http.StatusOK || rec.Body.String() != okBody {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestHeavyWaitsAtLeastRequested(t *testing.T) {
	start := time.Now()
	rec := serve(t, http.MethodGet, "/heavy?ms=50")
	if elapsed := time.Since(start); elapsed < heavyWait {
		t.Fatalf("respondeu em %v, menos que %v", elapsed, heavyWait)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != okBody {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestHeavyWithoutMSIsImmediate(t *testing.T) {
	for _, target := range []string{"/heavy", "/heavy?ms=0"} {
		if rec := serve(t, http.MethodGet, target); rec.Code != http.StatusOK {
			t.Fatalf("%s: got %d", target, rec.Code)
		}
	}
}

func TestHeavyInvalidMS(t *testing.T) {
	for _, target := range []string{"/heavy?ms=abc", "/heavy?ms=-1", "/heavy?ms=60001"} {
		if rec := serve(t, http.MethodGet, target); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d", target, rec.Code)
		}
	}
}

func TestHeavyCanceledContextReturnsEarly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/heavy?ms="+longWaitMS, nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		handler(0).ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(cancelBound):
		t.Fatal("handler nao retornou apos cancelamento")
	}
}

func TestNonGetIsRejected(t *testing.T) {
	for _, target := range []string{"/api", "/heavy"} {
		if rec := serve(t, http.MethodPost, target); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: got %d", target, rec.Code)
		}
	}
}

func TestHeavyAndAPIShareInflightLimit(t *testing.T) {
	pool := newRequestPool(1)
	h := handlerWithPool(pool)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	heavyDone := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/heavy?ms=60000", nil).WithContext(ctx))
		close(heavyDone)
	}()
	waitForPoolState(t, pool, 1, 0)

	apiDone := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api", nil))
		close(apiDone)
	}()
	waitForPoolState(t, pool, 1, 1)
	select {
	case <-apiDone:
		t.Fatal("/api respondeu antes de liberar a corrida /heavy")
	default:
	}

	cancel()
	select {
	case <-heavyDone:
	case <-time.After(cancelBound):
		t.Fatal("/heavy nao liberou a vaga apos cancelamento")
	}
	select {
	case <-apiDone:
	case <-time.After(cancelBound):
		t.Fatal("/api nao respondeu apos liberar a vaga")
	}
}

func TestRequestPoolUnlimited(t *testing.T) {
	pool := newRequestPool(0)
	for i := range 128 {
		if !pool.acquire(context.Background()) {
			t.Fatalf("acquire %d falhou", i)
		}
	}
	for range 128 {
		pool.release()
	}
}

func TestRequestPoolCancellationRemovesWaiter(t *testing.T) {
	pool := newRequestPool(1)
	if !pool.acquire(context.Background()) {
		t.Fatal("nao adquiriu a vaga inicial")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan bool, 1)
	go func() {
		result <- pool.acquire(ctx)
	}()
	waitForPoolState(t, pool, 1, 1)
	cancel()
	if <-result {
		t.Fatal("adquiriu vaga apos cancelamento")
	}
	waitForPoolState(t, pool, 1, 0)
	pool.release()
}

func TestRequestPoolGrantsWaitersFIFO(t *testing.T) {
	pool := newRequestPool(1)
	if !pool.acquire(context.Background()) {
		t.Fatal("nao adquiriu a vaga inicial")
	}
	order := make(chan int, 3)
	releaseWaiter := make(chan struct{})
	for id := 1; id <= 3; id++ {
		id := id
		go func() {
			if !pool.acquire(context.Background()) {
				order <- -id
				return
			}
			order <- id
			<-releaseWaiter
			pool.release()
		}()
		waitForPoolState(t, pool, 1, id)
	}
	pool.release()
	for expected := 1; expected <= 3; expected++ {
		select {
		case got := <-order:
			if got != expected {
				t.Fatalf("ordem de concessao = %d, esperado %d", got, expected)
			}
		case <-time.After(cancelBound):
			t.Fatalf("esperava a vaga FIFO %d", expected)
		}
		releaseWaiter <- struct{}{}
	}
}

func TestRequestPoolReleasesSlotAfterPanic(t *testing.T) {
	pool := newRequestPool(1)
	h := pool.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("falha")
	}))
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("handler nao propagou o panic")
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api", nil))
	}()
	if !pool.acquire(context.Background()) {
		t.Fatal("vaga nao foi liberada pelo defer")
	}
	pool.release()
}

func TestRunRejectsNegativeInflightLimit(t *testing.T) {
	if err := run(defaultAddr, -1); err == nil {
		t.Fatal("esperava erro para max-inflight negativo")
	}
}

func waitForPoolState(t *testing.T, pool *requestPool, active, waiting int) {
	t.Helper()
	deadline := time.Now().Add(cancelBound)
	var gotActive, gotWaiting int
	for time.Now().Before(deadline) {
		pool.mu.Lock()
		gotActive, gotWaiting = pool.active, len(pool.waiters)
		pool.mu.Unlock()
		if gotActive == active && gotWaiting == waiting {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("pool state = active %d waiting %d; esperado active %d waiting %d",
		gotActive, gotWaiting, active, waiting)
}
