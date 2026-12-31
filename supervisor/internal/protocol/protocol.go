package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	Version         = 1
	MaxFrameBytes   = 1 << 20 // 1 MiB
	MaxRequestIDLen = 64
)

const (
	OperationHealth  = "health"
	OperationExecute = "execute"
)

// Request represents a message sent to the supervisor.
type Request struct {
	Version   int             `json:"version"`
	RequestID string          `json:"request_id"`
	Operation string          `json:"operation"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// ExecutePayload contains the parameters for an execution request.
type ExecutePayload struct {
	Language       string `json:"language"`
	Code           string `json:"code"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	MemoryLimitMB  int    `json:"memory_limit_mb"`
}

// HealthResult represents the supervisor health response.
type HealthResult struct {
	Status           string `json:"status"`
	ExecutionEnabled bool   `json:"execution_enabled"`
}

// Error represents a structured supervisor error.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response represents a message returned by the supervisor.
type Response struct {
	Version   int             `json:"version"`
	RequestID string          `json:"request_id"`
	OK        bool            `json:"ok"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *Error          `json:"error,omitempty"`
}

// Validate checks whether a request follows the protocol.
func (r Request) Validate() error {
	if r.Version != Version {
		return fmt.Errorf(
			"unsupported protocol version: %d",
			r.Version,
		)
	}

	if !validRequestID(r.RequestID) {
		return errors.New("invalid request ID")
	}

	if len(r.Payload) > MaxFrameBytes {
		return errors.New("request payload exceeds maximum size")
	}

	if len(r.Payload) > 0 && !json.Valid(r.Payload) {
		return errors.New("request payload is not valid JSON")
	}

	switch r.Operation {
	case OperationHealth:
		if len(r.Payload) > 0 &&
			!bytes.Equal(bytes.TrimSpace(r.Payload), []byte("{}")) {
			return errors.New("health operation does not accept a payload")
		}

	case OperationExecute:
		if len(r.Payload) == 0 {
			return errors.New("execution payload is required")
		}

		var payload ExecutePayload

		decoder := json.NewDecoder(bytes.NewReader(r.Payload))
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(&payload); err != nil {
			return fmt.Errorf("invalid execution payload: %w", err)
		}

		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			return errors.New("execution payload contains trailing data")
		}

		if payload.Language != "python" {
			return errors.New("unsupported execution language")
		}

		if strings.TrimSpace(payload.Code) == "" {
			return errors.New("execution code cannot be empty")
		}

		if utf8.RuneCountInString(payload.Code) > 100_000 {
			return errors.New("execution code exceeds maximum length")
		}

		if payload.TimeoutSeconds < 1 ||
			payload.TimeoutSeconds > 30 {
			return errors.New("timeout must be between 1 and 30 seconds")
		}

		if payload.MemoryLimitMB < 32 ||
			payload.MemoryLimitMB > 1024 {
			return errors.New("memory limit must be between 32 and 1024 MB")
		}

	default:
		return fmt.Errorf("unsupported operation: %s", r.Operation)
	}

	return nil
}

// validRequestID allows a restricted set of ASCII characters.
func validRequestID(id string) bool {
	if len(id) == 0 || len(id) > MaxRequestIDLen {
		return false
	}

	for _, char := range id {
		if !(char >= 'a' && char <= 'z' ||
			char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' ||
			char == '-' || char == '_' || char == '.') {
			return false
		}
	}

	return true
}
