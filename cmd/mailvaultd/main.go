package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ardanlabs/conf/v3"
	"github.com/mailvault/mailvault/app/daemon"
)

// Injected at build time by ldflags.
var (
	BuildCommit = "undefined"
	BuildTime   = "undefined"
)

func main() {
	daemon.BuildCommit = BuildCommit
	daemon.BuildTime = BuildTime

	var cfg daemon.Config
	if err := cfg.Load(""); err != nil {
		// Config.Load already printed the help text before returning
		// conf.ErrHelpWanted, so --help just needs to exit cleanly rather than
		// panic into a stack trace.
		if errors.Is(err, conf.ErrHelpWanted) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, fmt.Errorf("loading config: %w", err))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := daemon.Run(ctx, cfg); err != nil {
		slog.Default().Error("daemon failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
