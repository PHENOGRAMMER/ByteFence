package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidHealthRequest(t *testing.T) {
	request := Request{
		Version:   Version,
		RequestID: "health-001",
		Operation: OperationHealth,
	}

	if err := request.Validate(); err != nil {
		t.Fatalf("Expected valid health request, got: %v", err)
	}
}

func TestValidExecutionRequest(t *testing.T) {
	payload, err := json.Marshal(ExecutePayload{
		Language:       "python",
		Code:           "print('Hello ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	})

	if err != nil {
		t.Fatal(err)
	}

	request := Request{
		Version:   Version,
		RequestID: "execute-001",
		Operation: OperationExecute,
		Payload:   payload,
	}

	if err := request.Validate(); err != nil {
		t.Fatalf("Expected valid execution request, got: %v", err)
	}
}

func TestUnsupportedVersionRejected(t *testing.T) {
	request := Request{
		Version:   99,
		RequestID: "test-001",
		Operation: OperationHealth,
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected unsupported version to be rejected")
	}
}

func TestInvalidRequestIDRejected(t *testing.T) {
	request := Request{
		Version:   Version,
		RequestID: "invalid request id",
		Operation: OperationHealth,
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected invalid request ID to be rejected")
	}
}

func TestUnsupportedOperationRejected(t *testing.T) {
	request := Request{
		Version:   Version,
		RequestID: "test-002",
		Operation: "delete_everything",
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected unsupported operation to be rejected")
	}
}

func TestEmptyExecutionCodeRejected(t *testing.T) {
	payload, _ := json.Marshal(ExecutePayload{
		Language:       "python",
		Code:           "   ",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	})

	request := Request{
		Version:   Version,
		RequestID: "execute-002",
		Operation: OperationExecute,
		Payload:   payload,
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected empty execution code to be rejected")
	}
}

func TestInvalidExecutionLimitsRejected(t *testing.T) {
	payload, _ := json.Marshal(ExecutePayload{
		Language:       "python",
		Code:           "print('test')",
		TimeoutSeconds: 100,
		MemoryLimitMB:  256,
	})

	request := Request{
		Version:   Version,
		RequestID: "execute-003",
		Operation: OperationExecute,
		Payload:   payload,
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected invalid timeout to be rejected")
	}
}

func TestUnknownExecutionFieldsRejected(t *testing.T) {
	payload := json.RawMessage(`{
		"language": "python",
		"code": "print('test')",
		"timeout_seconds": 5,
		"memory_limit_mb": 256,
		"run_as_root": true
	}`)

	request := Request{
		Version:   Version,
		RequestID: "execute-004",
		Operation: OperationExecute,
		Payload:   payload,
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected unknown execution field to be rejected")
	}
}

func TestOversizedRequestIDRejected(t *testing.T) {
	request := Request{
		Version:   Version,
		RequestID: strings.Repeat("a", MaxRequestIDLen+1),
		Operation: OperationHealth,
	}

	if err := request.Validate(); err == nil {
		t.Fatal("Expected oversized request ID to be rejected")
	}
}
