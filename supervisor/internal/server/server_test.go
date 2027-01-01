package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/orchestrator"
	"github.com/phenogrammer/bytefence/supervisor/internal/protocol"
)

func startTestServer(t *testing.T) string {
	t.Helper()

	socketPath := filepath.Join(t.TempDir(), "supervisor.sock")

	srv, err := Listen(socketPath)
	if err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)

	go func() {
		done <- srv.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Server shutdown failed: %v", err)
			}

		case <-time.After(3 * time.Second):
			t.Error("Server did not shut down in time")
			_ = srv.Close()
		}
	})

	return socketPath
}

type fakeExecutor struct {
	result  orchestrator.Result
	err     error
	called  bool
	payload protocol.ExecutePayload
}

func (f *fakeExecutor) Execute(
	ctx context.Context,
	payload protocol.ExecutePayload,
) (orchestrator.Result, error) {
	f.called = true
	f.payload = payload
	return f.result, f.err
}

func startTestServerWithExecutor(
	t *testing.T,
	executor Executor,
) string {
	t.Helper()

	socketPath := filepath.Join(t.TempDir(), "supervisor.sock")

	srv, err := ListenWithExecutor(socketPath, executor)
	if err != nil {
		t.Fatalf("start server with executor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)

	go func() {
		done <- srv.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server shutdown failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server did not shut down in time")
			_ = srv.Close()
		}
	})

	return socketPath
}

func sendRequest(
	t *testing.T,
	socketPath string,
	request protocol.Request,
) protocol.Response {
	t.Helper()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Failed to connect to supervisor: %v", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	if err := protocol.WriteFrame(conn, request); err != nil {
		t.Fatalf("Failed to write request: %v", err)
	}

	response, err := protocol.ReadResponse(conn)
	if err != nil {
		t.Fatalf("Failed to read response: %v", err)
	}

	return response
}

func TestSocketPermissions(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "supervisor.sock")

	srv, err := Listen(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatal(err)
	}

	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("Expected socket permissions 0600, got %04o", got)
	}
}

func TestEmptySocketPathRejected(t *testing.T) {
	_, err := Listen("")

	if err == nil {
		t.Fatal("Expected empty socket path to be rejected")
	}
}

func TestHealthRequest(t *testing.T) {
	socketPath := startTestServer(t)

	request := protocol.Request{
		Version:   protocol.Version,
		RequestID: "health-001",
		Operation: protocol.OperationHealth,
	}

	response := sendRequest(t, socketPath, request)

	if !response.OK {
		t.Fatalf("Expected successful response, got: %+v", response)
	}

	if response.RequestID != request.RequestID {
		t.Fatalf("Unexpected request ID: %s", response.RequestID)
	}

	var health protocol.HealthResult

	if err := json.Unmarshal(response.Result, &health); err != nil {
		t.Fatal(err)
	}

	if health.Status != "healthy" {
		t.Fatalf("Unexpected health status: %s", health.Status)
	}

	if health.ExecutionEnabled {
		t.Fatal("Execution must remain disabled")
	}
}

func TestExecutionRequestRejected(t *testing.T) {
	socketPath := startTestServer(t)

	payload, err := json.Marshal(protocol.ExecutePayload{
		Language:       "python",
		Code:           "print('Hello ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	})
	if err != nil {
		t.Fatal(err)
	}

	request := protocol.Request{
		Version:   protocol.Version,
		RequestID: "execute-001",
		Operation: protocol.OperationExecute,
		Payload:   payload,
	}

	response := sendRequest(t, socketPath, request)

	if response.OK {
		t.Fatal("Execution must remain disabled")
	}

	if response.Error == nil {
		t.Fatal("Expected structured error response")
	}

	if response.Error.Code != "SANDBOX_BACKEND_NOT_READY" {
		t.Fatalf("Unexpected error code: %s", response.Error.Code)
	}
}

func TestInvalidRequestRejected(t *testing.T) {
	socketPath := startTestServer(t)

	request := protocol.Request{
		Version:   99,
		RequestID: "invalid-001",
		Operation: protocol.OperationHealth,
	}

	response := sendRequest(t, socketPath, request)

	if response.OK {
		t.Fatal("Expected invalid request to be rejected")
	}

	if response.Error == nil {
		t.Fatal("Expected structured error response")
	}

	if response.Error.Code != "INVALID_REQUEST" {
		t.Fatalf("Unexpected error code: %s", response.Error.Code)
	}
}

func TestHealthReportsExecutionEnabled(t *testing.T) {
	executor := &fakeExecutor{}

	socketPath := startTestServerWithExecutor(t, executor)

	response := sendRequest(t, socketPath, protocol.Request{
		Version:   protocol.Version,
		RequestID: "health-enabled",
		Operation: protocol.OperationHealth,
	})

	if !response.OK {
		t.Fatalf("health request failed: %+v", response)
	}

	var health protocol.HealthResult

	if err := json.Unmarshal(response.Result, &health); err != nil {
		t.Fatal(err)
	}

	if !health.ExecutionEnabled {
		t.Fatal("execution should be enabled when an executor is configured")
	}
}

func TestExecutionRequestForwardedToExecutor(t *testing.T) {
	executor := &fakeExecutor{
		result: orchestrator.Result{
			Stdout:           []byte("Hello ByteFence\n"),
			Stderr:           []byte(""),
			ExitCode:         0,
			OOMKilled:        true,
			Duration:         15 * time.Millisecond,
			StdoutTotalBytes: 15,
		},
	}

	socketPath := startTestServerWithExecutor(t, executor)

	payload := protocol.ExecutePayload{
		Language:       "python",
		Code:           "print('Hello ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	response := sendRequest(t, socketPath, protocol.Request{
		Version:   protocol.Version,
		RequestID: "execute-success",
		Operation: protocol.OperationExecute,
		Payload:   payloadJSON,
	})

	if !response.OK {
		t.Fatalf("execution request failed: %+v", response.Error)
	}

	if !executor.called {
		t.Fatal("execution request did not reach the executor")
	}

	if executor.payload.Code != payload.Code {
		t.Fatalf("unexpected source forwarded: %q", executor.payload.Code)
	}

	var result executionResponse

	if err := json.Unmarshal(response.Result, &result); err != nil {
		t.Fatalf("decode execution result: %v", err)
	}

	if result.Stdout != "Hello ByteFence\n" {
		t.Fatalf("unexpected stdout: %q", result.Stdout)
	}

	if result.ExitCode != 0 {
		t.Fatalf("unexpected exit code: %d", result.ExitCode)
	}

	if result.DurationMS != 15 {
		t.Fatalf("unexpected duration: %d ms", result.DurationMS)
	}

	if !result.OOMKilled {
		t.Fatal("expected OOMKilled status to be preserved")
	}
}

func TestExecutionFailureIsStructured(t *testing.T) {
	executor := &fakeExecutor{
		err: errors.New("internal cgroup failure"),
	}

	socketPath := startTestServerWithExecutor(t, executor)

	payload, err := json.Marshal(protocol.ExecutePayload{
		Language:       "python",
		Code:           "print('ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	})
	if err != nil {
		t.Fatal(err)
	}

	response := sendRequest(t, socketPath, protocol.Request{
		Version:   protocol.Version,
		RequestID: "execute-failure",
		Operation: protocol.OperationExecute,
		Payload:   payload,
	})

	if response.OK {
		t.Fatal("expected execution failure")
	}

	if response.Error == nil {
		t.Fatal("expected structured error")
	}

	if response.Error.Code != errorExecutionFailed {
		t.Fatalf("unexpected error code: %s", response.Error.Code)
	}

	if response.Error.Message == "internal cgroup failure" {
		t.Fatal("internal error details must not leak into protocol responses")
	}
}
