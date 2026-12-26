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
	"github.com/mailvault/mailvault/internal/buildinfo"
)

// Injected at build time by ldflags. A build that sets none of them still
// reports what the Go toolchain embedded: see internal/buildinfo.
var (
	BuildVersion = buildinfo.Dev
	BuildCommit  = "undefined"
	BuildTime    = "undefined"
)

func main() {
	build := buildinfo.Resolve(buildinfo.Info{Version: BuildVersion, Commit: BuildCommit, Date: BuildTime})
	if build.Commit != "" {
		daemon.BuildCommit = build.Commit
	}
	if build.Date != "" {
		daemon.BuildTime = build.Date
	}

	var cfg daemon.Config
	if err := cfg.Load(""); err != nil {
		// Config.Load already printed the help text before returning
		// conf.ErrHelpWanted, so --help just needs to exit cleanly rather than
		// panic into a stack trace.
		if errors.Is(err, conf.ErrHelpWanted) {
			os.Exit(0)
		}
		// --version is answered before the configuration is judged: it is
		// what tells an operator which build they are trying to configure.
		if errors.Is(err, conf.ErrVersionWanted) {
			fmt.Println("mailvaultd", build)
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, fmt.Errorf("loading config: %w", err))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// With no argument the binary serves. An argument is a command for
	// whoever operates the server, run against the same configuration; one
	// that is not known is refused, because serving is the last thing a
	// mistyped command should do.
	switch command := cfg.Args.Num(0); command {
	case "":
		if err := daemon.Run(ctx, cfg); err != nil {
			slog.Default().Error("daemon failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	case daemon.CommandIssueKey:
		if err := daemon.IssueKey(ctx, cfg, cfg.Args[1:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "mailvaultd "+daemon.CommandIssueKey+":", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "mailvaultd: unknown command %q: run it with no argument to serve, or with %s <email> to issue an API key\n",
			command, daemon.CommandIssueKey)
		os.Exit(2)
	}
}
