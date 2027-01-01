package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/phenogrammer/bytefence/supervisor/internal/orchestrator"
	"github.com/phenogrammer/bytefence/supervisor/internal/server"
)

const version = "0.1.0-dev"
const defaultSocketPath = "/tmp/bytefence-supervisor.sock"

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("bytefence-supervisor", flag.ContinueOnError)
	flags.SetOutput(stderr)

	showVersion := flags.Bool("version", false, "Print supervisor version")
	socketPath := flags.String("socket", defaultSocketPath, "Unix socket path")

	internalInit := flags.Bool("internal-init", false, "Run namespace initialization")
	rootfsLower := flags.String("rootfs-lower", "", "Trusted lower root filesystem")
	executionsDir := flags.String("executions-dir", "", "Execution workspace parent")
	executionID := flags.String("execution-id", "", "Execution workspace identifier")
	executeSource := flags.Bool(
		"execute-source",
		false,
		"Execute Python source received through inherited FD 3",
	)

	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: bytefence-supervisor [options]")
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		return 2
	}

	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected positional arguments.")
		flags.Usage()
		return 2
	}

	if *showVersion {
		if *internalInit || *executeSource ||
			*rootfsLower != "" || *executionsDir != "" || *executionID != "" {
			fmt.Fprintln(stderr, "--version cannot be combined with internal initialization options")
			return 2
		}

		fmt.Fprintf(stdout, "ByteFence Supervisor %s\n", version)
		return 0
	}

	if *internalInit {
		if *rootfsLower == "" || *executionsDir == "" || *executionID == "" {
			fmt.Fprintln(
				stderr,
				"--rootfs-lower, --executions-dir and --execution-id are required with --internal-init",
			)
			return 2
		}

		err := runInternalInit(internalInitConfig{
			lowerRootFS:   *rootfsLower,
			executionsDir: *executionsDir,
			executionID:   *executionID,
			executeSource: *executeSource,
		})

		if err != nil {
			var userExit *userExecutionExitError
			if errors.As(err, &userExit) {
				return userExit.code
			}

			fmt.Fprintf(stderr, "Internal initialization failed: %v\n", err)
			return 1
		}

		return 0
	}

	if *rootfsLower != "" || *executionsDir != "" ||
		*executionID != "" || *executeSource {
		fmt.Fprintln(
			stderr,
			"Internal initialization configuration requires --internal-init",
		)
		return 2
	}

	executor, err := executionBackendFromEnvironment()
	if err != nil {
		fmt.Fprintf(stderr, "Unable to initialize execution backend: %v\n", err)
		return 1
	}

	srv, err := server.ListenWithExecutor(*socketPath, executor)
	if err != nil {
		fmt.Fprintf(stderr, "Unable to start supervisor: %v\n", err)
		return 1
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	fmt.Fprintf(
		stdout,
		"ByteFence Supervisor %s listening on %s\n",
		version,
		*socketPath,
	)

	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(stderr, "Supervisor server error: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, "ByteFence Supervisor stopped.")
	return 0
}

// executionBackendFromEnvironment initializes the optional execution backend.
//
// Execution is disabled by default. Enabling it requires all trusted
// runtime paths to be configured.
func executionBackendFromEnvironment() (server.Executor, error) {
	switch os.Getenv("BYTEFENCE_ENABLE_EXECUTION") {
	case "":
		return nil, nil

	case "1":
		// Explicit execution opt-in.

	default:
		return nil, errors.New(
			"BYTEFENCE_ENABLE_EXECUTION must be empty or set to 1",
		)
	}

	cfg := orchestrator.Config{
		CgroupRoot: os.Getenv("BYTEFENCE_CGROUP_ROOT"),

		LowerRootFS: os.Getenv("BYTEFENCE_ROOTFS_LOWER"),

		ExecutionsDir: os.Getenv("BYTEFENCE_ROOTFS_EXECUTIONS"),
	}

	service, err := orchestrator.New(cfg)
	if err != nil {
		return nil, fmt.Errorf(
			"initialize isolated execution service: %w",
			err,
		)
	}

	return service, nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
