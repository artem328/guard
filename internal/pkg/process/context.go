package process

import "context"

type Context interface {
	context.Context
	Fatal(error)
}

type ctx struct {
	context.Context
	cancel context.CancelFunc
	fatal  chan error
}

func (c *ctx) Fatal(err error) {
	select {
	case c.fatal <- err:
	default:
	}
}

func (c *ctx) stop() {
	c.cancel()
}

func (c *ctx) listenFatal() <-chan error {
	return c.fatal
}

func newCtx() *ctx {
	c, cancel := context.WithCancel(context.Background())

	return &ctx{
		Context: c,
		cancel:  cancel,
		fatal:   make(chan error, 1),
	}
}
