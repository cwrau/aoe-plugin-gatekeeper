// Package pathmap turns AoE's sandbox mounts into gatekeeper's path map.
package pathmap

import (
	"errors"
	"path/filepath"
	"unicode"
	"unicode/utf8"
)

// maxPathLen is gatekeeper's path length limit in bytes.
const maxPathLen = 4096

// Mount is one sandbox bind mount as reported by AoE.
type Mount struct {
	Host      string `json:"host"`
	Container string `json:"container"`
	ReadOnly  bool   `json:"read_only"`
}

// Pair is one entry of gatekeeper's path_map.
type Pair struct {
	Container string `json:"container"`
	Host      string `json:"host"`
}

// ErrNoMounts is returned when no mount yields a usable pair.
var ErrNoMounts = errors.New("no usable sandbox mounts")

// usable reports whether gatekeeper's path validation would accept p:
// absolute, clean, at most 4096 bytes, valid UTF-8, no control characters.
func usable(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > maxPathLen || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Pairs returns one pair per usable mount, in input order. Mounts whose host
// or container path gatekeeper would reject are skipped, as are later mounts
// repeating an already-mapped container path (first wins). It returns
// ErrNoMounts if nothing remains, since gatekeeper rejects an empty map.
func Pairs(mounts []Mount) ([]Pair, error) {
	var out []Pair
	seen := map[string]bool{}
	for _, m := range mounts {
		// ReadOnly is intentionally ignored: read-only mounts are mapped too.
		if !usable(m.Host) || !usable(m.Container) || seen[m.Container] {
			continue
		}
		seen[m.Container] = true
		out = append(out, Pair{Container: m.Container, Host: m.Host})
	}
	if len(out) == 0 {
		return nil, ErrNoMounts
	}
	return out, nil
}
