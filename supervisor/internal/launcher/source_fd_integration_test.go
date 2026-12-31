//go:build linux && amd64

package launcher

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/cgroups"
)

func TestNamespaceLauncherPreservesSourceFD(t *testing.T) {
	if os.Getenv(launcherIntegrationEnv) != "1" {
		t.Skip("set BYTEFENCE_LAUNCHER_INTEGRATION=1 to enable source FD integration test")
	}

	root := os.Getenv("BYTEFENCE_CGROUP_ROOT")
	if root == "" {
		t.Fatal("BYTEFENCE_CGROUP_ROOT is required")
	}

	manager, err := cgroups.NewManager(root)
	if err != nil {
		t.Fatalf("create cgroup manager: %v", err)
	}

	group, err := manager.Create(cgroups.Limits{
		CPUQuotaMicros:  100000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     256 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         64,
	})
	if err != nil {
		t.Fatalf("create integration cgroup: %v", err)
	}

	groupRemoved := false

	t.Cleanup(func() {
		if groupRemoved {
			return
		}

		ctx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
			t.Errorf("destroy integration cgroup: %v", err)
		}
	})

	base := t.TempDir()

	lowerRootFS := filepath.Join(base, "lower")
	executionsDir := filepath.Join(base, "executions")
	probePath := filepath.Join(base, "source-fd-probe")
	reportPath := filepath.Join(base, "source-fd-report")

	for _, directory := range []string{lowerRootFS, executionsDir} {
		if err := os.Mkdir(directory, 0755); err != nil {
			t.Fatal(err)
		}
	}

	// The probe reads FD 3 and writes a host-visible report for byte comparison.
	script := `#!/bin/sh
set -eu

cat <&3 > ` + shellQuote(reportPath) + `

printf '\nBYTEFENCE_SOURCE_FD_OK\n' >> ` + shellQuote(reportPath) + `
`

	if err := os.WriteFile(probePath, []byte(script), 0755); err != nil {
		t.Fatalf("write source FD probe: %v", err)
	}

	payload := bytes.Repeat(
		[]byte("BYTEFENCE_SOURCE_FD_PAYLOAD\nprint('descriptor handoff')\n"),
		4096,
	)

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create source pipe: %v", err)
	}

	cfg := NamespaceConfig{
		UnsharePath:    "/usr/bin/unshare",
		SupervisorPath: probePath,
		LowerRootFS:    lowerRootFS,
		ExecutionsDir:  executionsDir,
		ExecutionID:    strings.Repeat("c", 32),
	}

	cmd, err := NewNamespaceCommandWithFiles(cfg, reader)
	if err != nil {
		_ = reader.Close()
		_ = writer.Close()
		t.Fatalf("build command with source descriptor: %v", err)
	}

	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	marker := []byte("BYTEFENCE_SOURCE_FD_PAYLOAD")

	for _, argument := range cmd.Args {
		if bytes.Contains([]byte(argument), marker) {
			t.Fatal("source payload unexpectedly appears in command arguments")
		}
	}

	for _, variable := range cmd.Env {
		if bytes.Contains([]byte(variable), marker) {
			t.Fatal("source payload unexpectedly appears in environment")
		}
	}

	if len(cmd.ExtraFiles) != 1 {
		t.Fatalf("inherited descriptor count = %d, want 1", len(cmd.ExtraFiles))
	}

	if err := group.Start(cmd); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		t.Fatalf("start namespace process in cgroup: %v", err)
	}

	// The child now owns its duplicated FD 3.
	if err := reader.Close(); err != nil {
		t.Fatalf("close parent source reader: %v", err)
	}

	writeDone := make(chan error, 1)

	go func() {
		_, writeErr := io.Copy(writer, bytes.NewReader(payload))
		closeErr := writer.Close()
		writeDone <- errors.Join(writeErr, closeErr)
	}()

	waitDone := make(chan error, 1)

	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error

	select {
	case waitErr = <-waitDone:
		if waitErr != nil {
			_ = writer.Close()
		}

	case <-time.After(10 * time.Second):
		_ = group.Kill()
		_ = writer.Close()

		select {
		case waitErr = <-waitDone:
		case <-time.After(5 * time.Second):
			t.Fatal("namespace process did not terminate")
		}

		t.Fatalf("namespace source FD probe timed out: %v", waitErr)
	}

	select {
	case writeErr := <-writeDone:
		if writeErr != nil {
			t.Fatalf("write source payload: %v", writeErr)
		}

	case <-time.After(3 * time.Second):
		_ = writer.Close()
		t.Fatal("source pipe writer did not finish")
	}

	if waitErr != nil {
		t.Fatalf("namespace source FD probe failed: %v", waitErr)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	if err := group.Destroy(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("destroy integration cgroup: %v", err)
	}

	groupRemoved = true

	actual, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read source FD report: %v", err)
	}

	expected := make([]byte, 0, len(payload)+32)
	expected = append(expected, payload...)
	expected = append(expected, []byte("\nBYTEFENCE_SOURCE_FD_OK\n")...)

	if !bytes.Equal(actual, expected) {
		t.Fatalf(
			"source FD payload mismatch: got %d bytes, want %d bytes",
			len(actual),
			len(expected),
		)
	}

	t.Logf("Source payload size: %d bytes", len(payload))
	t.Log("FD 3 survived exec into unshare and its namespace child")
	t.Log("Source bytes arrived without command-line or environment transport")
	t.Log("Namespace process was contained in the execution cgroup")
	t.Log("Source FD integration completed successfully")
}
