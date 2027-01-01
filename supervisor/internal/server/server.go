package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/phenogrammer/bytefence/supervisor/internal/orchestrator"
	"github.com/phenogrammer/bytefence/supervisor/internal/protocol"
)

const (
	socketPermissions        = 0600
	maxConcurrentConnections = 32
	connectionTimeout        = 5 * time.Second

	// Allows execution time plus process cleanup and response delivery.
	executionCleanupAllowance = 10 * time.Second
)

const (
	errorInvalidRequest  = "INVALID_REQUEST"
	errorSandboxNotReady = "SANDBOX_BACKEND_NOT_READY"
	errorExecutionFailed = "EXECUTION_FAILED"
)

// Executor is the interface implemented by the execution orchestrator.
type Executor interface {
	Execute(
		ctx context.Context,
		payload protocol.ExecutePayload,
	) (orchestrator.Result, error)
}

// executionResponse is the public result returned over the Unix socket.
type executionResponse struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`

	ExitCode  int  `json:"exit_code"`
	TimedOut  bool `json:"timed_out"`
	Cancelled bool `json:"cancelled"`
	OOMKilled bool `json:"oom_killed"`

	DurationMS int64 `json:"duration_ms"`

	StdoutTotalBytes uint64 `json:"stdout_total_bytes"`
	StderrTotalBytes uint64 `json:"stderr_total_bytes"`

	StdoutTruncated bool `json:"stdout_truncated"`
	StderrTruncated bool `json:"stderr_truncated"`
}

// Server manages the ByteFence Unix domain socket.
type Server struct {
	listener  *net.UnixListener
	semaphore chan struct{}
	executor  Executor
	wg        sync.WaitGroup
}

// Listen starts the supervisor without an execution backend.
//
// This preserves the health-only mode used when the execution service
// has not been configured.
func Listen(socketPath string) (*Server, error) {
	return ListenWithExecutor(socketPath, nil)
}

// ListenWithExecutor starts the supervisor with an optional execution backend.
func ListenWithExecutor(
	socketPath string,
	executor Executor,
) (*Server, error) {
	if socketPath == "" {
		return nil, errors.New("socket path cannot be empty")
	}

	address := &net.UnixAddr{
		Name: socketPath,
		Net:  "unix",
	}

	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, fmt.Errorf("listen on Unix socket: %w", err)
	}

	listener.SetUnlinkOnClose(true)

	if err := os.Chmod(socketPath, socketPermissions); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("set socket permissions: %w", err)
	}

	return &Server{
		listener:  listener,
		semaphore: make(chan struct{}, maxConcurrentConnections),
		executor:  executor,
	}, nil
}

// Close closes the listening socket.
func (s *Server) Close() error {
	return s.listener.Close()
}

// Serve accepts connections until the context is cancelled or an error occurs.
func (s *Server) Serve(ctx context.Context) error {
	stopWatcher := make(chan struct{})

	go func() {
		select {
		case <-ctx.Done():
			_ = s.listener.Close()
		case <-stopWatcher:
		}
	}()

	defer func() {
		close(stopWatcher)
		_ = s.listener.Close()
		s.wg.Wait()
	}()

	for {
		conn, err := s.listener.Accept()

		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			return fmt.Errorf("accept Unix socket connection: %w", err)
		}

		select {
		case s.semaphore <- struct{}{}:
			s.wg.Add(1)

			go func(connection net.Conn) {
				defer s.wg.Done()
				defer func() {
					<-s.semaphore
				}()

				s.handleConnection(ctx, connection)
			}(conn)

		default:
			_ = conn.Close()
		}
	}
}

// handleConnection processes exactly one request per connection.
func (s *Server) handleConnection(
	serverCtx context.Context,
	conn net.Conn,
) {
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(connectionTimeout)); err != nil {
		return
	}

	request, err := protocol.ReadRequest(conn)

	if err != nil {
		s.writeError(
			conn,
			"invalid-request",
			errorInvalidRequest,
			"Request could not be processed.",
		)
		return
	}

	switch request.Operation {
	case protocol.OperationHealth:
		s.handleHealth(conn, request.RequestID)

	case protocol.OperationExecute:
		s.handleExecute(serverCtx, conn, request)

	default:
		s.writeError(
			conn,
			request.RequestID,
			errorInvalidRequest,
			"Unsupported operation.",
		)
	}
}

// handleHealth returns supervisor health and execution availability.
func (s *Server) handleHealth(conn net.Conn, requestID string) {
	result, err := json.Marshal(protocol.HealthResult{
		Status:           "healthy",
		ExecutionEnabled: s.executor != nil,
	})

	if err != nil {
		s.writeError(
			conn,
			requestID,
			"INTERNAL_ERROR",
			"Unable to construct health response.",
		)
		return
	}

	response := protocol.Response{
		Version:   protocol.Version,
		RequestID: requestID,
		OK:        true,
		Result:    result,
	}

	_ = protocol.WriteFrame(conn, response)
}

// handleExecute forwards one validated request to the orchestrator.
func (s *Server) handleExecute(
	serverCtx context.Context,
	conn net.Conn,
	request protocol.Request,
) {
	if s.executor == nil {
		s.writeError(
			conn,
			request.RequestID,
			errorSandboxNotReady,
			"Code execution is disabled until the isolated execution backend is configured.",
		)
		return
	}

	var payload protocol.ExecutePayload

	if err := json.Unmarshal(request.Payload, &payload); err != nil {
		s.writeError(
			conn,
			request.RequestID,
			errorInvalidRequest,
			"Execution payload could not be decoded.",
		)
		return
	}

	budget := time.Duration(payload.TimeoutSeconds)*time.Second +
		executionCleanupAllowance

	if err := conn.SetDeadline(time.Now().Add(budget)); err != nil {
		return
	}

	executionCtx, cancel := context.WithTimeout(serverCtx, budget)
	defer cancel()

	result, err := s.executor.Execute(executionCtx, payload)

	if err != nil {
		// Keep internal filesystem, cgroup and process details out of
		// the public protocol response.
		s.writeError(
			conn,
			request.RequestID,
			errorExecutionFailed,
			"Execution could not be completed safely.",
		)
		return
	}

	resultJSON, err := json.Marshal(executionResponse{
		Stdout: string(result.Stdout),
		Stderr: string(result.Stderr),

		ExitCode:  result.ExitCode,
		TimedOut:  result.TimedOut,
		Cancelled: result.Cancelled,
		OOMKilled: result.OOMKilled,

		DurationMS: result.Duration.Milliseconds(),

		StdoutTotalBytes: result.StdoutTotalBytes,
		StderrTotalBytes: result.StderrTotalBytes,

		StdoutTruncated: result.StdoutTruncated,
		StderrTruncated: result.StderrTruncated,
	})

	if err != nil {
		s.writeError(
			conn,
			request.RequestID,
			"INTERNAL_ERROR",
			"Unable to construct execution response.",
		)
		return
	}

	response := protocol.Response{
		Version:   protocol.Version,
		RequestID: request.RequestID,
		OK:        true,
		Result:    resultJSON,
	}

	_ = protocol.WriteFrame(conn, response)
}

// writeError sends a structured error response.
func (s *Server) writeError(
	conn net.Conn,
	requestID string,
	code string,
	message string,
) {
	response := protocol.Response{
		Version:   protocol.Version,
		RequestID: requestID,
		OK:        false,
		Error: &protocol.Error{
			Code:    code,
			Message: message,
		},
	}

	_ = protocol.WriteFrame(conn, response)
}
