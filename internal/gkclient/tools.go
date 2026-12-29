package gkclient

import (
	"context"
	"time"
)

const toolsTimeout = 19 * time.Second

type Tool struct {
	Name     string `json:"name"`
	ReadOnly bool   `json:"read_only"`
}

func (c *Client) Tools(ctx context.Context, name, kind, url string) ([]Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, toolsTimeout)
	defer cancel()
	slow := *c
	slow.http = c.stream
	req := struct {
		Name string `json:"name"`
		Type string `json:"type"`
		URL  string `json:"url"`
	}{name, kind, url}
	var resp struct {
		Tools []Tool `json:"tools"`
	}
	if err := slow.do(ctx, "POST", "/aoe/tools", req, &resp); err != nil {
		return nil, err
	}
	return resp.Tools, nil
}
