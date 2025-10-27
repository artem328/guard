package server

import (
	"context"
	"errors"
	"fmt"
	"guard/internal/auth"
	"guard/internal/pkg/process"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"
)

type hashComparer interface {
	Equal(raw, hashed []byte) (bool, error)
}

type Config struct {
	Port         uint32
	Store        auth.Storage
	HashComparer hashComparer
	CookieName   string
	Path         string
}

func Start(ctx process.Context, c Config) (stop func(), err error) {
	slog.Info("Starting server")

	addr := net.JoinHostPort("", strconv.FormatUint(uint64(c.Port), 10))

	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle(c.Path, handler(c))

	srv := http.Server{
		Handler:     recoverMiddleware(mux),
		ReadTimeout: 3 * time.Second,
	}

	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			ctx.Fatal(fmt.Errorf("serve error: %w", err))
		}
	}()

	slog.Info("Server is listening on " + addr)

	return func() {
		slog.Info("Shutting down server")

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := srv.Shutdown(ctx); err != nil {
			slog.Error("Failed to shutdown server", "err", err)
			return
		}

		slog.Info("Server shutdown")
	}, nil
}

func recoverMiddleware(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				slog.Error("panic during request", "method", r.Method, "url", r.URL.String(), "err", err)
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()

		h.ServeHTTP(w, r)
	})
}
