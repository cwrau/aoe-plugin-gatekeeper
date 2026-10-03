package pathmap

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPairsKeepsOrderAndBothWorktreeMounts(t *testing.T) {
	got, err := Pairs([]Mount{
		{Host: "/h/z", Container: "/workspace/z"},
		{Host: "/h/a", Container: "/workspace/a", ReadOnly: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []Pair{{"/workspace/z", "/h/z"}, {"/workspace/a", "/h/a"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPairsIncludesReadOnlyMounts(t *testing.T) {
	got, err := Pairs([]Mount{{Host: "/h/ro", Container: "/workspace/ro", ReadOnly: true}})
	if err != nil || !slices.Equal(got, []Pair{{"/workspace/ro", "/h/ro"}}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPairsSkipsUnusableAndDuplicates(t *testing.T) {
	got, err := Pairs([]Mount{
		{Host: "", Container: "/workspace/a"},
		{Host: "/h/a", Container: "relative"},
		{Host: "/h/b", Container: "/workspace/b"},
		{Host: "/h/c", Container: "/workspace/b"},
	})
	if err != nil || len(got) != 1 || got[0] != (Pair{"/workspace/b", "/h/b"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPairsUnusableMountDoesNotShadowLaterDuplicate(t *testing.T) {
	got, err := Pairs([]Mount{
		{Host: "relative", Container: "/workspace/b"},
		{Host: "/h/b", Container: "/workspace/b"},
	})
	if err != nil || !slices.Equal(got, []Pair{{"/workspace/b", "/h/b"}}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPairsSkipsPathsGatekeeperRejects(t *testing.T) {
	bad := map[string]string{
		"trailing slash": "/x/",
		"dotdot":         "/x/../y",
		"double slash":   "/x//y",
		"control char":   "/x/\x07y",
		"newline":        "/x/\ny",
		"too long":       "/" + strings.Repeat("a", 4096),
		"invalid utf8":   "/x/\xff",
	}
	valid := Mount{Host: "/h/ok", Container: "/workspace/ok"}
	want := []Pair{{"/workspace/ok", "/h/ok"}}
	for name, p := range bad {
		for side, m := range map[string]Mount{
			"host":      {Host: p, Container: "/workspace/bad"},
			"container": {Host: "/h/bad", Container: p},
		} {
			got, err := Pairs([]Mount{m, valid})
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%s/%s: got %v, %v", name, side, got, err)
			}
		}
	}
}

func TestPairsAcceptsMaxLengthPath(t *testing.T) {
	p := "/" + strings.Repeat("a", 4095)
	got, err := Pairs([]Mount{{Host: p, Container: "/workspace/a"}})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPairsErrorsWhenNothingUsable(t *testing.T) {
	for _, in := range [][]Mount{nil, {}, {{Host: "x", Container: "/y"}}} {
		got, err := Pairs(in)
		if !errors.Is(err, ErrNoMounts) || got != nil {
			t.Errorf("want ErrNoMounts and nil for %v, got %v, %v", in, got, err)
		}
	}
}
