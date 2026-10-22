package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKV is the host's plugin.storage.* contract in memory: get returns
// {value: null} for an absent key, cas swaps only when expected equals the
// stored value (null expected means absent).
type fakeKV struct {
	mu    sync.Mutex
	data  map[string]json.RawMessage
	calls []string
	fail  error
}

func newKV() *fakeKV { return &fakeKV{data: map[string]json.RawMessage{}} }

func (f *fakeKV) call(_ context.Context, method string, params any) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method)
	if f.fail != nil {
		return nil, f.fail
	}
	raw, _ := json.Marshal(params)
	var p struct {
		Key      string          `json:"key"`
		Value    json.RawMessage `json:"value"`
		Expected json.RawMessage `json:"expected"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	cur := f.data[p.Key]
	if cur == nil {
		cur = json.RawMessage("null")
	}
	switch method {
	case "plugin.storage.get":
		return json.Marshal(map[string]any{"value": cur})
	case "plugin.storage.set":
		f.data[p.Key] = p.Value
		return json.RawMessage("{}"), nil
	case "plugin.storage.cas":
		exp := p.Expected
		if exp == nil {
			exp = json.RawMessage("null")
		}
		if string(exp) != string(cur) {
			return json.Marshal(map[string]any{"swapped": false, "current": cur})
		}
		f.data[p.Key] = p.Value
		return json.Marshal(map[string]any{"swapped": true, "current": p.Value})
	}
	return nil, fmt.Errorf("unexpected method %s", method)
}

var t0 = time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)

func newStore(kv *fakeKV) *Store {
	s := New(kv.call)
	s.now = func() time.Time { return t0 }
	return s
}

func TestTokenSurvivesWorkerRestart(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	if err := newStore(kv).Put(ctx, "s1", "tok-1", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, ok, err := newStore(kv).Get(ctx, "s1") // a fresh store: empty memory
	if err != nil || !ok || got != "tok-1" {
		t.Fatalf("got %q ok=%v err=%v", got, ok, err)
	}
}

func TestGetHitsMemoryAfterFirstLookup(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	s := newStore(kv)
	if err := s.Put(ctx, "s1", "tok-1", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	kv.mu.Lock()
	kv.calls = nil
	kv.mu.Unlock()
	for range 3 {
		if _, ok, err := s.Get(ctx, "s1"); err != nil || !ok {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	}
	if len(kv.calls) != 0 {
		t.Fatalf("Get after Put must not touch the host store: %v", kv.calls)
	}
}

func TestUnknownSessionIsNotFoundNotAnError(t *testing.T) {
	_, ok, err := newStore(newKV()).Get(context.Background(), "nope")
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestPutReplacesTheSessionsPreviousToken(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	s := newStore(kv)
	_ = s.Put(ctx, "s1", "old", t0.Add(time.Hour))
	_ = s.Put(ctx, "s1", "new", t0.Add(time.Hour))
	got, _, _ := newStore(kv).Get(ctx, "s1")
	if got != "new" {
		t.Fatalf("got %q", got)
	}
}

func TestExpiredTokenIsNotReturnedAndIsPruned(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	s := newStore(kv)
	_ = s.Put(ctx, "gone", "tok-gone", t0.Add(-time.Second))
	if _, ok, _ := newStore(kv).Get(ctx, "gone"); ok {
		t.Fatal("expired token returned")
	}
	_ = s.Put(ctx, "s2", "tok-2", t0.Add(time.Hour))
	if strings.Contains(string(kv.data[storageKey]), "tok-gone") {
		t.Fatalf("expired entry not pruned: %s", kv.data[storageKey])
	}
}

func TestDeleteRemovesTheToken(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	s := newStore(kv)
	_ = s.Put(ctx, "s1", "tok-1", t0.Add(time.Hour))
	if err := s.Delete(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := newStore(kv).Get(ctx, "s1"); ok {
		t.Fatal("token still stored")
	}
	if _, ok, _ := s.Get(ctx, "s1"); ok {
		t.Fatal("token still in memory")
	}
}

func TestConcurrentPutsFromTwoStoresLoseNothing(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := newStore(kv).Put(ctx, fmt.Sprintf("s%d", i), fmt.Sprintf("tok-%d", i), t0.Add(time.Hour)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for i := range 20 {
		if got, ok, _ := newStore(kv).Get(ctx, fmt.Sprintf("s%d", i)); !ok || got != fmt.Sprintf("tok-%d", i) {
			t.Fatalf("s%d: got %q ok=%v", i, got, ok)
		}
	}
}

func TestCapEvictsTheSoonestExpiring(t *testing.T) {
	kv := newKV()
	ctx := context.Background()
	s := newStore(kv)
	for i := range maxEntries + 5 {
		if err := s.Put(ctx, fmt.Sprintf("s%03d", i), "tok", t0.Add(time.Hour+time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	fresh := newStore(kv)
	for i := range 5 {
		if _, ok, _ := fresh.Get(ctx, fmt.Sprintf("s%03d", i)); ok {
			t.Fatalf("s%03d should have been evicted", i)
		}
	}
	if _, ok, _ := fresh.Get(ctx, fmt.Sprintf("s%03d", maxEntries+4)); !ok {
		t.Fatal("newest entry evicted")
	}
}

func TestStorageErrorsSurfaceWithoutTheToken(t *testing.T) {
	kv := newKV()
	kv.fail = errors.New("host down")
	s := newStore(kv)
	err := s.Put(context.Background(), "s1", "SECRET-TOKEN", t0.Add(time.Hour))
	if err == nil || strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatalf("err: %v", err)
	}
	if _, _, err := s.Get(context.Background(), "s1"); err == nil {
		t.Fatal("Get must report a storage failure, not 'not found'")
	}
}
