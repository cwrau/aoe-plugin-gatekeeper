package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
)

type namedGK struct {
	*fakeGK
	names   []string
	failReg error
}

func (n *namedGK) RegisterNamed(ctx context.Context, label, profile string, paths []pathmap.Pair, exp time.Duration, names []string) (string, string, error) {
	if n.failReg != nil {
		return "", "", n.failReg
	}
	n.names = names
	return n.Register(ctx, label, profile, paths, exp, true)
}

func TestANamedRegistrarCreatesTheSessionOnceWithTheNames(t *testing.T) {
	gk := &namedGK{fakeGK: newFake()}
	gk.sessions = append(gk.sessions, gkSession("old1", "aoe:s1"))
	s := svc(gk, nil)
	if _, err := s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(gk.names, ","); got != "ha" {
		t.Fatalf("names %q", got)
	}
	if got := strings.Join(gk.calls, " "); got != "list register:aoe:s1 revoke:old1" {
		t.Fatalf("a second session must not be created to set upstreams: %s", got)
	}
	if gk.lastDefs != nil {
		t.Fatal("definitions must not be handed to a named registrar")
	}
}

func TestANamedRegistrarFailureKeepsTheOldSession(t *testing.T) {
	gk := &namedGK{fakeGK: newFake(), failReg: errors.New("unknown upstream")}
	gk.sessions = append(gk.sessions, gkSession("old1", "aoe:s1"))
	s := svc(gk, nil)
	if _, err := s.Rewrite(context.Background(), req("s1")); err == nil || !strings.Contains(err.Error(), "register gatekeeper session") {
		t.Fatalf("%v", err)
	}
	if got := strings.Join(gk.calls, " "); got != "list" {
		t.Fatalf("%s", got)
	}
}

func gkSession(id, label string) gkclient.Session { return gkclient.Session{ID: id, Label: label} }
