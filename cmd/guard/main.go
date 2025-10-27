package main

import (
	"context"
	"fmt"
	"guard/internal/auth"
	"guard/internal/pkg/argon2id"
	"guard/internal/pkg/process"
	"guard/internal/server"
	"log/slog"
	"os"
	"time"
)

func main() {
	if err := process.Run(process.RunnerFn(func(ctx process.Context) error {
		slog.Info("Starting")

		defaultTTL := 15 * time.Minute
		if os.Getenv("DEFAULT_TTL") != "" {
			var err error
			if defaultTTL, err = time.ParseDuration(os.Getenv("DEFAULT_TTL")); err != nil {
				return fmt.Errorf("failed to parse default ttl: %w", err)
			}
		}

		users, err := auth.ParseUsers(os.Getenv("USERS"), defaultTTL)
		if err != nil {
			return err
		}

		storage, err := auth.NewFileCachedStorage(os.Getenv("SESSION_FILE"), users)
		if err != nil {
			return err
		}
		arg := argon2id.Argon2id{}

		go func(ctx context.Context, s auth.Storage) {
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.Tick(5 * time.Minute):
					if err := s.Persist(); err != nil {
						slog.Error("Failed to persist auth storage", "err", err)
					}
				}
			}
		}(ctx, storage)

		conf := server.Config{
			Port:         8000,
			Store:        storage,
			HashComparer: arg,
			CookieName:   os.Getenv("COOKIE_NAME"),
			Path:         os.Getenv("AUTH_PATH"),
		}

		if conf.CookieName == "" {
			conf.CookieName = "__guard_session__"
		}

		if conf.Path == "" {
			conf.Path = "/__guard_auth__"
		}

		stopServer, err := server.Start(ctx, conf)
		if err != nil {
			return err
		}

		slog.Info("Started")

		<-ctx.Done()

		slog.Info("Stopping")

		stopServer()
		if err := storage.Persist(); err != nil {
			slog.Error("Failed to persist auth storage during shutdown", "err", err)
		}

		slog.Info("Stopped")

		return nil
	})); err != nil {
		slog.Error("Main process failed", "err", err)
		os.Exit(1)
	}
}
