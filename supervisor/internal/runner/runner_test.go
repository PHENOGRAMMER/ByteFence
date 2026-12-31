//go:build linux && amd64

package runner

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if err := cfg.Validate(); err != nil {
		t.Fatalf("default configuration is invalid: %v", err)
	}

	if cfg.Timeout != DefaultExecutionTimeout {
		t.Errorf("timeout = %s", cfg.Timeout)
	}
}

func TestConfigRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "zero timeout",
			mutate: func(c *Config) {
				c.Timeout = 0
			},
		},
		{
			name: "negative timeout",
			mutate: func(c *Config) {
				c.Timeout = -time.Second
			},
		},
		{
			name: "timeout too long",
			mutate: func(c *Config) {
				c.Timeout = MaxExecutionTimeout + time.Second
			},
		},
		{
			name: "negative output limit",
			mutate: func(c *Config) {
				c.OutputLimitPerStream = -1
			},
		},
		{
			name: "output limit too large",
			mutate: func(c *Config) {
				c.OutputLimitPerStream = 2 * 1024 * 1024
			},
		},
		{
			name: "zero cleanup timeout",
			mutate: func(c *Config) {
				c.CleanupTimeout = 0
			},
		},
		{
			name: "zero poll interval",
			mutate: func(c *Config) {
				c.PollInterval = 0
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			test.mutate(&cfg)

			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Validate() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestRunRejectsNilArguments(t *testing.T) {
	cfg := DefaultConfig()

	if _, err := Run(context.Background(), nil, exec.Command("/bin/true"), cfg); err == nil {
		t.Fatal("expected nil cgroup to be rejected")
	}

	if _, err := Run(context.Background(), nil, nil, cfg); err == nil {
		t.Fatal("expected nil command to be rejected")
	}

	group := (*cgroups.Cgroup)(nil)

	if _, err := Run(context.Background(), group, nil, cfg); err == nil {
		t.Fatal("expected nil cgroup and command to be rejected")
	}
}

func TestRunRejectsContextCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "/bin/true")

	_, err := Run(
		context.Background(),
		nil,
		cmd,
		DefaultConfig(),
	)

	if err == nil {
		t.Fatal("expected context-controlled command to be rejected")
	}
}

func TestRunRejectsPreconfiguredOutput(t *testing.T) {
	cmd := exec.Command("/bin/true")
	cmd.Stdout = nil

	// A non-nil writer is rejected before attempting to start a process.
	cmd.Stdout = discardWriter{}

	_, err := Run(
		context.Background(),
		nil,
		cmd,
		DefaultConfig(),
	)

	if err == nil {
		t.Fatal("expected preconfigured output to be rejected")
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) {
	return len(p), nil
}
