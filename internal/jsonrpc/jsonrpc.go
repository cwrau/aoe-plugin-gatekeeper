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
	"log/slog"
	"slices"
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

// A Conn serves exactly one connection: Serve is one-shot, and once it returns
// the Conn is closed for good (pending and future Calls fail).
type Conn struct {
	wmu sync.Mutex
	out io.Writer

	mu       sync.Mutex
	nextID   int
	pending  map[int]chan envelope
	handlers map[string]Handler
	notifies map[string]func(json.RawMessage)
	ordered  map[string]func(json.RawMessage)

	closed    chan struct{}
	closeOnce sync.Once
}

var errInternal = &RPCError{Code: -32603, Message: "internal error"}

func NewConn(out io.Writer) *Conn {
	return &Conn{
		out:      out,
		nextID:   1_000_000,
		pending:  map[int]chan envelope{},
		handlers: map[string]Handler{},
		notifies: map[string]func(json.RawMessage){},
		ordered:  map[string]func(json.RawMessage){},
		closed:   make(chan struct{}),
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

// OnNotifyOrdered registers a notification handler that runs on the read loop,
// so notifications of this method are handled in the order they arrived. It must
// return quickly (hand the work to a queue); anything slow belongs in OnNotify.
func (c *Conn) OnNotifyOrdered(method string, f func(json.RawMessage)) {
	c.mu.Lock()
	c.ordered[method] = f
	c.mu.Unlock()
}

func (c *Conn) write(msg map[string]any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return c.writeLine(data)
}

func (c *Conn) writeLine(data []byte) error {
	data = append(slices.Clip(data), '\n')
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.out.Write(data)
	return err
}

// reply marshals the response first so an unmarshalable result still yields an
// error reply instead of silence. Write errors cannot be answered and are dropped.
func (c *Conn) reply(id json.RawMessage, result any, herr error) {
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if herr != nil {
		var re *RPCError
		switch {
		case !errors.As(herr, &re):
			re = &RPCError{Code: -32000, Message: herr.Error()}
		case re == nil: // typed-nil *RPCError
			re = errInternal
		}
		msg["error"] = re
	} else {
		msg["result"] = result
	}
	data, err := json.Marshal(msg)
	if err != nil {
		c.replyInternal(id)
		return
	}
	_ = c.writeLine(data)
}

// dispatch runs a request handler and writes its reply. A panic anywhere in
// that path (handler, result MarshalJSON, typed-nil error) is recovered and
// answered with a fixed internal error. The panic value is deliberately neither
// replied nor logged, as it may hold secrets. The panic happens before any
// write, so the fallback cannot double-reply.
func (c *Conn) dispatch(ctx context.Context, env envelope, h Handler) {
	defer func() {
		if recover() != nil {
			slog.Error("handler panicked", "method", env.Method)
			c.replyInternal(env.ID)
		}
	}()
	res, err := h(context.WithValue(ctx, requestIDKey{}, env.ID), env.Params)
	c.reply(env.ID, res, err)
}

type requestIDKey struct{}

// RequestID returns the host-allocated id (such as "h-7") of the request a
// handler is serving, or "" outside a handler. mcp.cancel names a request by it.
func RequestID(ctx context.Context) string {
	raw, _ := ctx.Value(requestIDKey{}).(json.RawMessage)
	var id string
	if json.Unmarshal(raw, &id) != nil {
		return ""
	}
	return id
}

func (c *Conn) replyInternal(id json.RawMessage) {
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": errInternal})
	if err != nil {
		return
	}
	_ = c.writeLine(data)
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
	case <-c.closed:
		return nil, fmt.Errorf("%s: connection closed", method)
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

// Serve reads until EOF or ctx is done. Handlers run on their own goroutines.
// Serve may be called only once per Conn. When it returns, handler contexts are cancelled and pending Calls fail.
func (c *Conn) Serve(ctx context.Context, in io.Reader) error {
	ctx, cancel := context.WithCancel(ctx)
	defer c.closeOnce.Do(func() { close(c.closed) })
	defer cancel()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		var head struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(line, &head) != nil {
			continue
		}
		var env envelope
		if err := json.Unmarshal(line, &env); err != nil {
			if head.Method != "" || len(head.ID) == 0 {
				continue
			}
			// Malformed reply: still complete a matching pending Call.
			env = envelope{ID: head.ID, Error: &RPCError{Code: -32700, Message: "malformed reply"}}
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
				c.dispatch(ctx, env, h)
			}(env)
		case env.Method != "":
			c.mu.Lock()
			f, inline := c.ordered[env.Method]
			if !inline {
				f = c.notifies[env.Method]
			}
			c.mu.Unlock()
			switch {
			case f == nil:
			case inline:
				f(env.Params)
			default:
				go f(env.Params)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return sc.Err()
}
