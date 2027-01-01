//go:build linux && amd64

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phenogrammer/bytefence/supervisor/internal/capture"
	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
	"github.com/phenogrammer/bytefence/supervisor/internal/execution"
	"github.com/phenogrammer/bytefence/supervisor/internal/launcher"
	"github.com/phenogrammer/bytefence/supervisor/internal/protocol"
	"github.com/phenogrammer/bytefence/supervisor/internal/rootfs"
	"github.com/phenogrammer/bytefence/supervisor/internal/runner"
)

const (
	defaultCPUQuotaMicros  int64 = 100000
	defaultCPUPeriodMicros int64 = 100000
	defaultPidsMax         int64 = 32

	defaultOutputLimit = capture.DefaultStreamLimit
)

type Result struct {
	Stdout []byte
	Stderr []byte

	StdoutTotalBytes uint64
	StderrTotalBytes uint64

	StdoutTruncated bool
	StderrTruncated bool

	ExitCode  int
	TimedOut  bool
	Cancelled bool
	OOMKilled bool

	Duration time.Duration
}

// Execute runs submitted Python source inside a fully isolated sandbox.
//
// The runner owns process execution and cgroup destruction.
// The orchestrator owns the rootfs workspace and removes it only after
// confirming that the execution cgroup is empty and removed.
func (s *Service) Execute(
	ctx context.Context,
	payload protocol.ExecutePayload,
) (Result, error) {
	result := Result{
		ExitCode: -1,
	}

	if s == nil {
		return result, errors.New("orchestrator service cannot be nil")
	}

	if ctx == nil {
		return result, errors.New("execution context cannot be nil")
	}

	if err := validatePayload(payload); err != nil {
		return result, fmt.Errorf("invalid execution request: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return result, err
	}

	source, err := execution.CreateSealedSource(
		[]byte(payload.Code),
	)
	if err != nil {
		return result, fmt.Errorf("prepare sealed source: %w", err)
	}
	defer source.Close()

	workspace, err := s.rootfsManager.Create()
	if err != nil {
		return result, fmt.Errorf("create execution workspace: %w", err)
	}

	group, err := s.cgroupManager.Create(limitsFor(payload))
	if err != nil {
		cleanupErr := workspace.Cleanup()

		return result, errors.Join(
			fmt.Errorf("create execution cgroup: %w", err),
			wrapWorkspaceCleanupError(cleanupErr),
		)
	}

	namespaceConfig := launcher.NamespaceConfig{
		UnsharePath:    s.config.UnsharePath,
		SupervisorPath: s.config.SupervisorPath,
		LowerRootFS:    s.config.LowerRootFS,
		ExecutionsDir:  s.config.ExecutionsDir,
		ExecutionID:    workspace.ID(),
		ExecuteSource:  true,
	}

	cmd, err := launcher.NewNamespaceCommandWithFiles(
		namespaceConfig,
		source,
	)
	if err != nil {
		cleanupErr := cleanupExecution(group, workspace)

		return result, errors.Join(
			fmt.Errorf("build isolated namespace command: %w", err),
			cleanupErr,
		)
	}

	runnerConfig := runner.Config{
		Timeout: time.Duration(payload.TimeoutSeconds) * time.Second,

		OutputLimitPerStream: defaultOutputLimit,

		CleanupTimeout: runner.DefaultCleanupTimeout,
		PollInterval:   runner.DefaultPollInterval,
	}

	executionResult, runErr := runner.Run(
		ctx,
		group,
		cmd,
		runnerConfig,
	)

	result = convertResult(executionResult)

	// Cleanup is deliberately performed after runner.Run returns.
	// It is unsafe to remove the writable rootfs while any process in
	// the execution cgroup might still be using it.
	cleanupErr := cleanupExecution(group, workspace)

	return result, errors.Join(runErr, cleanupErr)
}

// validatePayload repeats the protocol's important execution bounds.
//
// Keeping these checks at the service boundary prevents other internal
// callers from accidentally bypassing request validation.
func validatePayload(payload protocol.ExecutePayload) error {
	if payload.Language != "python" {
		return errors.New("only Python execution is supported")
	}

	if !utf8.ValidString(payload.Code) {
		return errors.New("source code must be valid UTF-8")
	}

	if strings.TrimSpace(payload.Code) == "" {
		return errors.New("source code cannot be empty")
	}

	if utf8.RuneCountInString(payload.Code) > 100000 {
		return errors.New("source code exceeds 100,000 Unicode code points")
	}

	if payload.TimeoutSeconds < 1 || payload.TimeoutSeconds > 30 {
		return errors.New("timeout must be between 1 and 30 seconds")
	}

	if payload.MemoryLimitMB < 32 || payload.MemoryLimitMB > 1024 {
		return errors.New("memory limit must be between 32 and 1024 MB")
	}

	return nil
}

// limitsFor applies the trusted resource policy.
//
// Requesters can select memory and timeout within the validated bounds.
// CPU, PID and swap limits remain controlled by ByteFence.
func limitsFor(payload protocol.ExecutePayload) cgroups.Limits {
	return cgroups.Limits{
		CPUQuotaMicros:  defaultCPUQuotaMicros,
		CPUPeriodMicros: defaultCPUPeriodMicros,

		MemoryBytes: int64(payload.MemoryLimitMB) * 1024 * 1024,

		MemorySwapBytes: 0,

		PidsMax: defaultPidsMax,
	}
}

// convertResult converts the low-level runner result into the
// orchestrator's public execution result.
func convertResult(input runner.Result) Result {
	return Result{
		Stdout: input.Stdout.Data,
		Stderr: input.Stderr.Data,

		StdoutTotalBytes: input.Stdout.TotalBytes,
		StderrTotalBytes: input.Stderr.TotalBytes,

		StdoutTruncated: input.Stdout.Truncated,
		StderrTruncated: input.Stderr.Truncated,

		ExitCode:  input.ExitCode,
		TimedOut:  input.TimedOut,
		Cancelled: input.Cancelled,
		OOMKilled: input.OOMKilled,

		Duration: input.Duration,
	}
}

// cleanupExecution enforces the required destruction order.
//
// If the cgroup cannot be emptied and removed, the rootfs workspace
// is deliberately retained for safety.
func cleanupExecution(
	group *cgroups.Cgroup,
	workspace *rootfs.Execution,
) error {
	if group == nil {
		return errors.New("cannot clean workspace without an execution cgroup")
	}

	if workspace == nil {
		return errors.New("execution workspace cannot be nil")
	}

	var destroyErr error

	if !group.IsRemoved() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			runner.DefaultCleanupTimeout,
		)

		destroyErr = group.Destroy(
			ctx,
			runner.DefaultPollInterval,
		)

		cancel()
	}

	if !group.IsRemoved() {
		return errors.Join(
			fmt.Errorf(
				"execution cgroup %s remains; retaining workspace %s",
				group.ID(),
				workspace.ID(),
			),
			destroyErr,
		)
	}

	return errors.Join(destroyErr, workspace.Cleanup())
}

func wrapWorkspaceCleanupError(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("clean execution workspace: %w", err)
}
