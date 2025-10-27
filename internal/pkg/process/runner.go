package process

type Runner interface {
	Run(Context) error
}

type RunnerFn func(Context) error

func (r RunnerFn) Run(ctx Context) error {
	if r == nil {
		return nil
	}

	return r(ctx)
}
