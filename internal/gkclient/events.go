package gkclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// maxEventBytes bounds one event, comfortably above what gatekeeper sends (a
// pending entry carries at most 16 KiB of arguments, a snapshot a handful of
// those), so a broken server cannot make the worker buffer without limit.
const maxEventBytes = 1 << 20

// eventIDPattern is a gatekeeper event id: a number that only goes up.
var eventIDPattern = regexp.MustCompile(`^[0-9]{1,20}$`)

// Event is one server-sent event of GET /pending/events.
type Event struct {
	ID   string
	Kind string
	Data []byte
}

// EventStream reads server-sent events from the admin socket.
type EventStream struct {
	body io.ReadCloser
	r    *bufio.Reader
}

// Events opens GET /pending/events. A non-empty lastEventID asks gatekeeper to
// resume after that event. The returned stream has no overall timeout; end it
// by canceling ctx or calling Close.
func (c *Client) Events(ctx context.Context, lastEventID string) (*EventStream, error) {
	if lastEventID != "" && !eventIDPattern.MatchString(lastEventID) {
		return nil, errors.New("invalid gatekeeper event id")
	}
	u := url.URL{Scheme: "http", Host: "gatekeeper", Path: "/pending/events"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := c.stream.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gatekeeper admin socket: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		_ = resp.Body.Close()
		return nil, &StatusError{Code: resp.StatusCode}
	}
	return &EventStream{body: resp.Body, r: bufio.NewReaderSize(resp.Body, 64<<10)}, nil
}

// Close ends the stream.
func (s *EventStream) Close() error { return s.body.Close() }

// Next returns the next event, skipping comments such as the keepalive. It
// returns io.EOF when the server ends the stream cleanly.
func (s *EventStream) Next() (Event, error) {
	var (
		ev      Event
		data    []string
		pending bool
		size    int
	)
	for {
		line, err := s.readLine(maxEventBytes - size)
		if err != nil {
			return Event{}, err
		}
		size += len(line)
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		switch {
		case line == "":
			if !pending {
				continue
			}
			ev.Data = []byte(strings.Join(data, "\n"))
			return ev, nil
		case strings.HasPrefix(line, ":"):
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "id":
			ev.ID = value
		case "event":
			ev.Kind = value
		case "data":
			data = append(data, value)
		default:
			continue
		}
		pending = true
	}
}

// readLine reads one line including its newline, failing when it would exceed
// limit bytes so an unbounded line cannot grow the buffer.
func (s *EventStream) readLine(limit int) (string, error) {
	if limit <= 0 {
		return "", errors.New("gatekeeper event too large")
	}
	var buf bytes.Buffer
	for {
		chunk, err := s.r.ReadSlice('\n')
		if buf.Len()+len(chunk) > limit {
			return "", errors.New("gatekeeper event too large")
		}
		buf.Write(chunk)
		switch {
		case err == nil:
			return buf.String(), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && buf.Len() == 0:
			return "", io.EOF
		default:
			return "", err
		}
	}
}
