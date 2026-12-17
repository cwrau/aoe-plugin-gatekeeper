package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestLiveSessionsReadsTheIDsAoEListsAndFailsOnAnythingElse(t *testing.T) {
	reply := func(raw string, err error) callFunc {
		return func(_ context.Context, method string, _ any) (json.RawMessage, error) {
			if method != "sessions.list" {
				t.Errorf("method %s", method)
			}
			return json.RawMessage(raw), err
		}
	}
	got, err := liveSessions(context.Background(), reply(`{"sessions":[{"id":"a","title":"x","trashed":false},{"id":""},{"id":"b","trashed":true}]}`, nil))
	if err != nil || len(got) != 2 || got["a"].Trashed || !got["b"].Trashed {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := liveSessions(context.Background(), reply(`[]`, nil)); err == nil {
		t.Fatal("a malformed reply must not read as no sessions")
	}
	if _, err := liveSessions(context.Background(), reply(``, errors.New("denied"))); err == nil {
		t.Fatal("want error")
	}
}
