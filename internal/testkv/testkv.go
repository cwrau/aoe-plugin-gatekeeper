// Package testkv is the host's plugin.storage.* methods in memory, for tests
// that play the AoE host against the real worker.
package testkv

import (
	"encoding/json"
	"sync"
)

// KV answers plugin.storage.get/set/cas like the host: get returns
// {value: null} for an absent key and cas swaps only when expected equals the
// stored value (null expected means absent).
type KV struct {
	mu   sync.Mutex
	data map[string]json.RawMessage
}

func New() *KV { return &KV{data: map[string]json.RawMessage{}} }

// Answer returns the JSON result for a storage method, or false for any other
// method.
func (k *KV) Answer(method, key string, value, expected json.RawMessage) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur := k.data[key]
	if cur == nil {
		cur = json.RawMessage("null")
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	switch method {
	case "plugin.storage.get":
		return enc(map[string]any{"value": cur}), true
	case "plugin.storage.set":
		k.data[key] = value
		return "{}", true
	case "plugin.storage.cas":
		if expected == nil {
			expected = json.RawMessage("null")
		}
		if string(expected) != string(cur) {
			return enc(map[string]any{"swapped": false, "current": cur}), true
		}
		k.data[key] = value
		return enc(map[string]any{"swapped": true, "current": value}), true
	}
	return "", false
}

// Get returns the stored value of a key, nil when absent.
func (k *KV) Get(key string) json.RawMessage {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.data[key]
}

// Dump returns all stored data as JSON.
func (k *KV) Dump() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	b, _ := json.Marshal(k.data)
	return string(b)
}
