//go:build linux && amd64

package runner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/capture"
	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
)

const (
	MaxExecutionTimeout = 30 * time.Second

	DefaultExecutionTimeout = 5 * time.Second
	DefaultCleanupTimeout   = 5 * time.Second
	DefaultPollInterval     = 10 * time.Millisecond
)

var (
	ErrInvalidConfig    = errors.New("invalid execution runner configuration")
	ErrProcessNotReaped = errors.New("execution process could not be reaped")
)

// Config controls process lifetime and output retention.
type Config struct {
	Timeout              time.Duration
	OutputLimitPerStream int
	CleanupTimeout       time.Duration
	PollInterval         time.Duration
}

// DefaultConfig returns conservative execution defaults.
func DefaultConfig() Config {
	return Config{
		Timeout:              DefaultExecutionTimeout,
		OutputLimitPerStream: capture.DefaultStreamLimit,
		CleanupTimeout:       DefaultCleanupTimeout,
		PollInterval:         DefaultPollInterval,
	}
}

// Validate checks runner configuration.
func (c Config) Validate() error {
	if c.Timeout <= 0 || c.Timeout > MaxExecutionTimeout {
		return fmt.Errorf(
			"%w: timeout must be greater than zero and at most %s",
			ErrInvalidConfig,
			MaxExecutionTimeout,
		)
	}

	if c.OutputLimitPerStream < 0 ||
		c.OutputLimitPerStream > capture.MaxStreamLimit {
		return fmt.Errorf(
			"%w: output limit must be between 0 and %d bytes per stream",
			ErrInvalidConfig,
			capture.MaxStreamLimit,
		)
	}

	if c.CleanupTimeout <= 0 {
		return fmt.Errorf("%w: cleanup timeout must be positive", ErrInvalidConfig)
	}

	if c.PollInterval <= 0 {
		return fmt.Errorf("%w: poll interval must be positive", ErrInvalidConfig)
	}

	return nil
}

// Result describes a completed execution.
type Result struct {
	Stdout capture.Snapshot
	Stderr capture.Snapshot

	ExitCode  int
	TimedOut  bool
	Cancelled bool
	OOMKilled bool

	Duration time.Duration
}

// Run starts cmd atomically inside group, captures bounded output, enforces
// a deadline, terminates all remaining cgroup processes and removes the
// cgroup.
//
// The caller must supply a fresh cgroup and an unstarted exec.Cmd.
//
// This function owns the cgroup lifecycle: after it returns, the cgroup
// should have been removed. The caller can then safely clean up the
// associated rootfs workspace.
//
// Do not construct cmd with exec.CommandContext. Cancellation and timeout
// are managed here through cgroup.kill, not through process-only cancellation.
func Run(
	ctx context.Context,
	group *cgroups.Cgroup,
	cmd *exec.Cmd,
	cfg Config,
) (Result, error) {
	result := Result{
		ExitCode: -1,
	}

	if ctx == nil {
		return result, errors.New("execution context cannot be nil")
	}

	if cmd == nil {
		return result, errors.New("execution command cannot be nil")
	}

	if err := cfg.Validate(); err != nil {
		return result, err
	}

	if cmd.Process != nil || cmd.ProcessState != nil {
		return result, errors.New("execution command has already been started")
	}

	if cmd.Cancel != nil {
		return result, errors.New(
			"execution command must not use exec.CommandContext",
		)
	}

	if cmd.Stdout != nil || cmd.Stderr != nil {
		return result, errors.New(
			"execution command output is managed by the runner",
		)
	}

	if group == nil {
		return result, errors.New("execution cgroup cannot be nil")
	}

	if err := ctx.Err(); err != nil {
		return result, err
	}

	stdout, err := capture.NewLimitedBuffer(cfg.OutputLimitPerStream)
	if err != nil {
		return result, fmt.Errorf("create stdout capture: %w", err)
	}

	stderr, err := capture.NewLimitedBuffer(cfg.OutputLimitPerStream)
	if err != nil {
		return result, fmt.Errorf("create stderr capture: %w", err)
	}

	cmd.Stdout = stdout
	cmd.Stderr = stderr

	// Capture baseline cgroup memory events before starting the workload.
	memoryEventsBefore, err := group.MemoryEvents()
	if err != nil {
		cleanupErr := destroyCgroup(group, cfg)

		return result, errors.Join(
			fmt.Errorf("read initial execution memory events: %w", err),
			cleanupErr,
		)
	}

	startedAt := time.Now()

	// The cgroup must be cleaned up even if atomic process creation fails.
	if err := group.Start(cmd); err != nil {
		cleanupErr := destroyCgroup(group, cfg)

		return result, errors.Join(
			fmt.Errorf("start process inside execution cgroup: %w", err),
			cleanupErr,
		)
	}

	waitChannel := make(chan error, 1)

	go func() {
		waitChannel <- cmd.Wait()
	}()

	timeout := time.NewTimer(cfg.Timeout)
	defer timeout.Stop()

	var (
		waitErr        error
		waitReceived   bool
		terminationErr error
	)

	select {
	case waitErr = <-waitChannel:
		waitReceived = true

	case <-timeout.C:
		result.TimedOut = true

		if err := group.Kill(); err != nil {
			terminationErr = errors.Join(
				terminationErr,
				fmt.Errorf("kill timed-out execution cgroup: %w", err),
			)
		}

	case <-ctx.Done():
		result.Cancelled = true

		if err := group.Kill(); err != nil {
			terminationErr = errors.Join(
				terminationErr,
				fmt.Errorf("kill cancelled execution cgroup: %w", err),
			)
		}
	}

	result.Duration = time.Since(startedAt)

	// On timeout or cancellation, wait for the direct process to be reaped.
	if !waitReceived {
		waitErr, waitReceived = awaitProcess(waitChannel, cfg.CleanupTimeout)

		if !waitReceived {
			terminationErr = errors.Join(
				terminationErr,
				ErrProcessNotReaped,
			)
		}
	}

	if waitReceived && cmd.ProcessState != nil {
		result.ExitCode = cmd.ProcessState.ExitCode()
	}

	// Read memory events before destroying the cgroup.
	// oom_kill and oom_group_kill identify actual OOM termination.
	memoryEventsAfter, memoryEventsErr := group.MemoryEvents()

	if memoryEventsErr != nil {
		terminationErr = errors.Join(
			terminationErr,
			fmt.Errorf("read final execution memory events: %w", memoryEventsErr),
		)
	} else {
		result.OOMKilled =
			memoryEventsAfter.OOMKill > memoryEventsBefore.OOMKill ||
				memoryEventsAfter.OOMGroupKill > memoryEventsBefore.OOMGroupKill
	}

	// A direct process may exit while descendants remain in the cgroup.
	// Always kill, wait for emptiness and remove the cgroup.
	cleanupErr := destroyCgroup(group, cfg)

	if !waitReceived {
		// A successful cgroup cleanup should cause the direct process to
		// finish as well. Reap it before returning.
		waitErr, waitReceived = awaitProcess(waitChannel, cfg.CleanupTimeout)

		if !waitReceived {
			terminationErr = errors.Join(
				terminationErr,
				ErrProcessNotReaped,
			)
		} else if cmd.ProcessState != nil {
			result.ExitCode = cmd.ProcessState.ExitCode()
		}
	}

	// A nonzero exit status is a workload result, not a runner failure.
	var exitErr *exec.ExitError

	if waitErr != nil && !errors.As(waitErr, &exitErr) {
		terminationErr = errors.Join(
			terminationErr,
			fmt.Errorf("wait for execution process: %w", waitErr),
		)
	}

	result.Stdout = stdout.Snapshot()
	result.Stderr = stderr.Snapshot()

	var contextErr error
	if result.Cancelled {
		contextErr = ctx.Err()
	}

	return result, errors.Join(
		terminationErr,
		cleanupErr,
		contextErr,
	)
}

func awaitProcess(
	waitChannel <-chan error,
	timeout time.Duration,
) (error, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-waitChannel:
		return err, true

	case <-timer.C:
		return nil, false
	}
}

func destroyCgroup(group *cgroups.Cgroup, cfg Config) error {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		cfg.CleanupTimeout,
	)
	defer cancel()

	if err := group.Destroy(ctx, cfg.PollInterval); err != nil {
		return fmt.Errorf("destroy execution cgroup: %w", err)
	}

	return nil
}
