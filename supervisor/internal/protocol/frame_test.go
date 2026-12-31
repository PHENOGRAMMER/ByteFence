package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func TestRequestFrameRoundTrip(t *testing.T) {
	payload, err := json.Marshal(ExecutePayload{
		Language:       "python",
		Code:           "print('Hello ByteFence')",
		TimeoutSeconds: 5,
		MemoryLimitMB:  256,
	})
	if err != nil {
		t.Fatal(err)
	}

	original := Request{
		Version:   Version,
		RequestID: "request-001",
		Operation: OperationExecute,
		Payload:   payload,
	}

	var buffer bytes.Buffer

	if err := WriteFrame(&buffer, original); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	decoded, err := ReadRequest(&buffer)
	if err != nil {
		t.Fatalf("ReadRequest failed: %v", err)
	}

	if decoded.RequestID != original.RequestID {
		t.Fatalf("Expected request ID %q, got %q",
			original.RequestID, decoded.RequestID)
	}

	if decoded.Operation != original.Operation {
		t.Fatalf("Expected operation %q, got %q",
			original.Operation, decoded.Operation)
	}
}

func TestResponseFrameRoundTrip(t *testing.T) {
	result, err := json.Marshal(HealthResult{
		Status:           "healthy",
		ExecutionEnabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	original := Response{
		Version:   Version,
		RequestID: "health-001",
		OK:        true,
		Result:    result,
	}

	var buffer bytes.Buffer

	if err := WriteFrame(&buffer, original); err != nil {
		t.Fatal(err)
	}

	decoded, err := ReadResponse(&buffer)
	if err != nil {
		t.Fatal(err)
	}

	if decoded.RequestID != original.RequestID {
		t.Fatalf("Unexpected request ID: %q", decoded.RequestID)
	}

	var health HealthResult

	if err := json.Unmarshal(decoded.Result, &health); err != nil {
		t.Fatal(err)
	}

	if health.Status != "healthy" || health.ExecutionEnabled {
		t.Fatalf("Unexpected health result: %+v", health)
	}
}

func TestReadFrameRejectsZeroLength(t *testing.T) {
	input := []byte{0, 0, 0, 0}

	_, err := ReadFrame(bytes.NewReader(input))

	if err == nil {
		t.Fatal("Expected zero-length frame to be rejected")
	}
}

func TestReadFrameRejectsOversizedFrame(t *testing.T) {
	var header [frameHeaderSize]byte

	binary.BigEndian.PutUint32(
		header[:],
		uint32(MaxFrameBytes+1),
	)

	_, err := ReadFrame(bytes.NewReader(header[:]))

	if err == nil {
		t.Fatal("Expected oversized frame to be rejected")
	}
}

func TestReadFrameRejectsTruncatedHeader(t *testing.T) {
	input := []byte{0, 0}

	_, err := ReadFrame(bytes.NewReader(input))

	if err == nil {
		t.Fatal("Expected truncated header to be rejected")
	}
}

func TestReadFrameRejectsTruncatedPayload(t *testing.T) {
	var input bytes.Buffer

	var header [frameHeaderSize]byte

	binary.BigEndian.PutUint32(header[:], 5)

	input.Write(header[:])
	input.WriteString("ab")

	_, err := ReadFrame(&input)

	if err == nil {
		t.Fatal("Expected truncated payload to be rejected")
	}
}

func TestReadRequestRejectsUnknownFields(t *testing.T) {
	input := []byte(
		`{"version":1,"request_id":"test-001",` +
			`"operation":"health","unexpected":true}`,
	)

	var buffer bytes.Buffer

	header := make([]byte, frameHeaderSize)
	binary.BigEndian.PutUint32(header, uint32(len(input)))

	buffer.Write(header)
	buffer.Write(input)

	_, err := ReadRequest(&buffer)

	if err == nil {
		t.Fatal("Expected unknown JSON field to be rejected")
	}
}

func TestReadRequestRejectsInvalidJSON(t *testing.T) {
	input := []byte(`{"version":}`)

	var buffer bytes.Buffer

	header := make([]byte, frameHeaderSize)
	binary.BigEndian.PutUint32(header, uint32(len(input)))

	buffer.Write(header)
	buffer.Write(input)

	_, err := ReadRequest(&buffer)

	if err == nil {
		t.Fatal("Expected invalid JSON to be rejected")
	}
}

func TestWriteFrameRejectsOversizedMessage(t *testing.T) {
	message := struct {
		Data string `json:"data"`
	}{
		Data: strings.Repeat("a", MaxFrameBytes+1),
	}

	var buffer bytes.Buffer

	err := WriteFrame(&buffer, message)

	if err == nil {
		t.Fatal("Expected oversized message to be rejected")
	}

	if buffer.Len() != 0 {
		t.Fatal("Expected no data to be written")
	}
}

func TestReadResponseRejectsMissingError(t *testing.T) {
	response := Response{
		Version:   Version,
		RequestID: "request-001",
		OK:        false,
	}

	var buffer bytes.Buffer

	if err := WriteFrame(&buffer, response); err != nil {
		t.Fatal(err)
	}

	_, err := ReadResponse(&buffer)

	if err == nil {
		t.Fatal("Expected failed response without error to be rejected")
	}
}
