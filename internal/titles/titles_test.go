package titles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type sent chan map[string]string

func (s sent) SetTitles(_ context.Context, t map[string]string) error {
	s <- t
	return nil
}

func syncer(out sent, reply string, listErr, targetErr error) *Syncer {
	return New(func(_ context.Context, method string, _ any) (json.RawMessage, error) {
		if method != "sessions.list" {
			return nil, errors.New("unexpected " + method)
		}
		return json.RawMessage(reply), listErr
	}, func(context.Context) (Gatekeeper, error) {
		if targetErr != nil || out == nil {
			return nil, targetErr
		}
		return out, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestSyncSendsTheTitlesOfLiveSessions(t *testing.T) {
	out := make(sent, 1)
	syncer(out, `{"sessions":[
		{"id":"00000000000000a1","title":"fix the build"},
		{"id":"00000000000000a2","title":"old","archived":true},
		{"id":"00000000000000a3","title":"gone","trashed":true},
		{"id":"00000000000000a4","title":""},
		{"id":"not-an-id","title":"x"},
		{"id":"00000000000000a5","title":"`+strings.Repeat("é", 500)+`"}
	]}`, nil, nil).Sync(context.Background())
	got := <-out
	long := got["00000000000000a5"]
	delete(got, "00000000000000a5")
	want := map[string]string{"00000000000000a1": "fix the build", "00000000000000a2": "old"}
	if !maps.Equal(got, want) || utf8.RuneCountInString(long) != maxRunes {
		t.Fatalf("sent %v, long title of %d", got, utf8.RuneCountInString(long))
	}
}

func TestSyncFitsGatekeepersBodyAndKeepsUnarchivedSessions(t *testing.T) {
	var rows []string
	for i := range 2000 {
		rows = append(rows, fmt.Sprintf(`{"id":"%016x","title":%q,"archived":%v}`, i, strings.Repeat("<", 128), i < 1000))
	}
	out := make(sent, 1)
	syncer(out, `{"sessions":[`+strings.Join(rows, ",")+`]}`, nil, nil).Sync(context.Background())
	got := <-out
	body, err := json.Marshal(got)
	if err != nil || len(body) > 64<<10 || len(got) == 0 {
		t.Fatalf("%d titles in %d bytes, %v", len(got), len(body), err)
	}
	if _, ok := got[fmt.Sprintf("%016x", 1999)]; !ok {
		t.Fatal("the newest unarchived session is missing")
	}
	if _, ok := got[fmt.Sprintf("%016x", 999)]; ok {
		t.Fatal("an archived session went before an unarchived one")
	}
}

func TestSyncSendsNothingWhenItCannotKnowTheTitles(t *testing.T) {
	out := make(sent, 1)
	for _, s := range []*Syncer{
		syncer(out, "", errors.New("no"), nil),
		syncer(out, "nonsense", nil, nil),
		syncer(out, `{}`, nil, nil),
		syncer(out, `{"sessions":[]}`, nil, errors.New("no")),
		syncer(nil, `{"sessions":[]}`, nil, nil),
	} {
		s.Sync(context.Background())
	}
	if len(out) != 0 {
		t.Fatalf("sent %v", <-out)
	}
}

func TestKickSyncsAgain(t *testing.T) {
	out := make(sent)
	s := syncer(out, `{"sessions":[]}`, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Run(ctx, time.Hour)
	for range 2 {
		select {
		case <-out:
		case <-time.After(5 * time.Second):
			t.Fatal("no sync")
		}
		s.Kick()
	}
}
