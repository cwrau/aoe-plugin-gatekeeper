package main

import (
	"bufio"
	"log/slog"
	"os"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
	}
	logger.Info("stdin closed, shutting down")
}
