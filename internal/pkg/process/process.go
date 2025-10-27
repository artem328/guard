package process

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

var ErrForcefulShutdown = errors.New("forcefully shutdown")

func Run(r Runner) error {
	c := newCtx()
	done := make(chan struct{})

	go func() {
		defer close(done)

		if err := r.Run(c); err != nil {
			c.Fatal(err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sig:
		c.stop()

		select {
		case <-done:
			return nil
		case err := <-c.listenFatal():
			return fmt.Errorf("fatal: %w", err)
		case <-sig:
			return ErrForcefulShutdown
		}
	case <-done:
		return nil
	case err := <-c.listenFatal():
		return fmt.Errorf("fatal: %w", err)
	}
}
