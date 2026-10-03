package pathmap

import "testing"

func TestPairsKeepsOrderAndBothWorktreeMounts(t *testing.T) {
	got, err := Pairs([]Mount{
		{Host: "/h/repo", Container: "/workspace/repo"},
		{Host: "/h/wt", Container: "/workspace/wt", ReadOnly: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []Pair{{"/workspace/repo", "/h/repo"}, {"/workspace/wt", "/h/wt"}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v", got)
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

func TestPairsErrorsWhenNothingUsable(t *testing.T) {
	for _, in := range [][]Mount{nil, {}, {{Host: "x", Container: "/y"}}} {
		if _, err := Pairs(in); err == nil {
			t.Errorf("want error for %v", in)
		}
	}
}
