package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const frameHeaderSize = 4

// WriteFrame encodes a message as JSON with a 4-byte length prefix.
func WriteFrame(w io.Writer, message any) error {
	data, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("encode frame: %w", err)
	}

	if len(data) == 0 || len(data) > MaxFrameBytes {
		return fmt.Errorf(
			"frame size %d is outside the permitted range",
			len(data),
		)
	}

	var header [frameHeaderSize]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))

	if err := writeAll(w, header[:]); err != nil {
		return fmt.Errorf("write frame header: %w", err)
	}

	if err := writeAll(w, data); err != nil {
		return fmt.Errorf("write frame payload: %w", err)
	}

	return nil
}

// ReadFrame reads a length-prefixed frame with a strict size limit.
func ReadFrame(r io.Reader) ([]byte, error) {
	var header [frameHeaderSize]byte

	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read frame header: %w", err)
	}

	size := binary.BigEndian.Uint32(header[:])

	if size == 0 || size > uint32(MaxFrameBytes) {
		return nil, fmt.Errorf("invalid frame size: %d", size)
	}

	data := make([]byte, int(size))

	if _, err := io.ReadFull(r, data); err != nil {
		return nil, fmt.Errorf("read frame payload: %w", err)
	}

	return data, nil
}

// ReadRequest reads, decodes, and validates a supervisor request.
func ReadRequest(r io.Reader) (Request, error) {
	data, err := ReadFrame(r)
	if err != nil {
		return Request{}, err
	}

	var request Request

	if err := decodeStrictJSON(data, &request); err != nil {
		return Request{}, fmt.Errorf("decode request: %w", err)
	}

	if err := request.Validate(); err != nil {
		return Request{}, fmt.Errorf("validate request: %w", err)
	}

	return request, nil
}

// ReadResponse reads and validates a supervisor response.
func ReadResponse(r io.Reader) (Response, error) {
	data, err := ReadFrame(r)
	if err != nil {
		return Response{}, err
	}

	var response Response

	if err := decodeStrictJSON(data, &response); err != nil {
		return Response{}, fmt.Errorf("decode response: %w", err)
	}

	if response.Version != Version {
		return Response{}, fmt.Errorf(
			"unsupported response version: %d",
			response.Version,
		)
	}

	if !validRequestID(response.RequestID) {
		return Response{}, errors.New("invalid response request ID")
	}

	if response.OK && response.Error != nil {
		return Response{}, errors.New(
			"successful response cannot contain an error",
		)
	}

	if !response.OK && response.Error == nil {
		return Response{}, errors.New(
			"failed response must contain an error",
		)
	}

	return response, nil
}

// decodeStrictJSON rejects unknown fields and trailing JSON values.
func decodeStrictJSON(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(destination); err != nil {
		return err
	}

	var extra any

	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values in frame")
		}

		return fmt.Errorf("invalid trailing JSON: %w", err)
	}

	return nil
}

// writeAll handles writers that perform partial writes.
func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)

		if err != nil {
			return err
		}

		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}

		data = data[n:]
	}

	return nil
}
