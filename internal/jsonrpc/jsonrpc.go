// Package jsonrpc implements the newline-delimited JSON-RPC 2.0 channel AoE
// supervises a plugin worker through. Unlike the pr-watch template it accepts
// host-initiated requests with string ids ("h-<n>") and runs their handlers off
// the read loop, so a handler may itself Call the host (config.get).
package jsonrpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

const maxLine = 8 << 20

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("%s (code %d)", e.Message, e.Code) }

type Handler func(ctx context.Context, params json.RawMessage) (any, error)

type envelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
}

type Conn struct {
	wmu sync.Mutex
	out io.Writer

	mu       sync.Mutex
	nextID   int
	pending  map[int]chan envelope
	handlers map[string]Handler
	notifies map[string]func(json.RawMessage)
}

func NewConn(out io.Writer) *Conn {
	return &Conn{
		out:      out,
		nextID:   1_000_000,
		pending:  map[int]chan envelope{},
		handlers: map[string]Handler{},
		notifies: map[string]func(json.RawMessage){},
	}
}

// Handle registers a handler for host-initiated requests.
func (c *Conn) Handle(method string, h Handler) {
	c.mu.Lock()
	c.handlers[method] = h
	c.mu.Unlock()
}

// OnNotify registers a notification handler; it runs on its own goroutine.
func (c *Conn) OnNotify(method string, f func(json.RawMessage)) {
	c.mu.Lock()
	c.notifies[method] = f
	c.mu.Unlock()
}

func (c *Conn) write(msg map[string]any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.out.Write(data)
	return err
}

func (c *Conn) reply(id json.RawMessage, result any, herr error) {
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if herr != nil {
		var re *RPCError
		if !errors.As(herr, &re) {
			re = &RPCError{Code: -32000, Message: herr.Error()}
		}
		msg["error"] = re
	} else {
		msg["result"] = result
	}
	_ = c.write(msg)
}

// Call sends a worker-initiated request and waits for the matching reply, which
// Serve delivers.
func (c *Conn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan envelope, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	if err := c.write(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		return nil, fmt.Errorf("write %s: %w", method, err)
	}
	select {
	case env := <-ch:
		if env.Error != nil {
			return nil, fmt.Errorf("%s: %w", method, env.Error)
		}
		return env.Result, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

// Serve reads until EOF or ctx is done. Handlers run on their own goroutines.
func (c *Conn) Serve(ctx context.Context, in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		var env envelope
		if json.Unmarshal(line, &env) != nil {
			continue
		}
		switch {
		case env.Method == "" && len(env.ID) > 0:
			var id int
			if json.Unmarshal(env.ID, &id) != nil {
				continue
			}
			c.mu.Lock()
			ch := c.pending[id]
			c.mu.Unlock()
			if ch != nil {
				select {
				case ch <- env:
				default: // duplicate reply; never block the read loop
				}
			}
		case env.Method != "" && len(env.ID) > 0 && string(env.ID) != "null":
			c.mu.Lock()
			h := c.handlers[env.Method]
			c.mu.Unlock()
			if h == nil {
				c.reply(env.ID, nil, &RPCError{Code: -32601, Message: fmt.Sprintf("unknown method %q", env.Method)})
				continue
			}
			go func(env envelope) {
				res, err := h(ctx, env.Params)
				c.reply(env.ID, res, err)
			}(env)
		case env.Method != "":
			c.mu.Lock()
			f := c.notifies[env.Method]
			c.mu.Unlock()
			if f != nil {
				go f(env.Params)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return sc.Err()
}
