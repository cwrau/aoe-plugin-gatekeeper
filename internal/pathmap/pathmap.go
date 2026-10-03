// Package pathmap turns AoE's sandbox mounts into gatekeeper's path map.
package pathmap

import (
	"errors"
	"path/filepath"
)

type Mount struct {
	Host      string `json:"host"`
	Container string `json:"container"`
	ReadOnly  bool   `json:"read_only"`
}

type Pair struct {
	Container string `json:"container"`
	Host      string `json:"host"`
}

var ErrNoMounts = errors.New("no usable sandbox mounts")

func Pairs(mounts []Mount) ([]Pair, error) {
	var out []Pair
	seen := map[string]bool{}
	for _, m := range mounts {
		if !filepath.IsAbs(m.Host) || !filepath.IsAbs(m.Container) || seen[m.Container] {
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
