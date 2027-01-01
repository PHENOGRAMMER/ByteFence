//go:build linux

package mounts

import (
	"strings"
	"testing"
)

func TestVerifyPrivateMountInfo(t *testing.T) {
	input := `36 25 0:32 / / rw,relatime - overlay overlay rw
37 36 0:34 / /proc rw,nosuid,nodev,noexec - proc proc rw
38 36 0:35 / /dev rw,nosuid - tmpfs tmpfs rw
`

	if err := VerifyPrivateMountInfo(strings.NewReader(input)); err != nil {
		t.Fatalf("Expected private mounts to pass: %v", err)
	}
}

func TestRejectSharedMount(t *testing.T) {
	input := `36 25 0:32 / / rw shared:1 - overlay overlay rw
`

	if err := VerifyPrivateMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("Expected shared mount to be rejected")
	}
}

func TestRejectSlaveMount(t *testing.T) {
	input := `36 25 0:32 / / rw master:1 - overlay overlay rw
`

	if err := VerifyPrivateMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("Expected slave mount to be rejected")
	}
}

func TestRejectPropagationSource(t *testing.T) {
	input := `36 25 0:32 / / rw propagate_from:1 - overlay overlay rw
`

	if err := VerifyPrivateMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("Expected propagation source to be rejected")
	}
}

func TestRejectUnbindableMount(t *testing.T) {
	input := `36 25 0:32 / / rw unbindable - overlay overlay rw
`

	if err := VerifyPrivateMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("Expected unbindable mount to be rejected")
	}
}

func TestRejectMalformedMountInfo(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "missing separator",
			input: "36 25 0:32 / / rw",
		},
		{
			name:  "incomplete mount fields",
			input: "36 25 0:32 / / - overlay overlay rw",
		},
		{
			name:  "empty input",
			input: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyPrivateMountInfo(strings.NewReader(tt.input))

			if err == nil {
				t.Fatal("Expected malformed mountinfo to be rejected")
			}
		})
	}
}

func TestRejectMixedPropagation(t *testing.T) {
	input := `36 25 0:32 / / rw - overlay overlay rw
37 36 0:34 / /proc rw shared:2 - proc proc rw
`

	if err := VerifyPrivateMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("Expected mixed mount propagation to be rejected")
	}
}

func TestVerifyRootReadOnlyMountInfo(t *testing.T) {
	input := `36 25 0:32 / / ro,nosuid,nodev,relatime - overlay overlay rw
37 36 0:34 / /work rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=67108864
38 36 0:35 / /tmp rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=33554432
`

	if err := VerifyRootReadOnlyMountInfo(strings.NewReader(input)); err != nil {
		t.Fatalf("expected read-only root mount to pass: %v", err)
	}
}

func TestRejectWritableRootMount(t *testing.T) {
	input := `36 25 0:32 / / rw,nosuid,nodev,relatime - overlay overlay rw
`

	if err := VerifyRootReadOnlyMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("expected writable root mount to be rejected")
	}
}

func TestRejectRootMountMissingSecurityFlags(t *testing.T) {
	tests := []struct {
		name    string
		options string
	}{
		{
			name:    "missing nosuid",
			options: "ro,nodev,relatime",
		},
		{
			name:    "missing nodev",
			options: "ro,nosuid,relatime",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := "36 25 0:32 / / " + tt.options + " - overlay overlay rw\n"

			if err := VerifyRootReadOnlyMountInfo(strings.NewReader(input)); err == nil {
				t.Fatal("expected root mount missing a security flag to be rejected")
			}
		})
	}
}

func TestRejectMissingRootMount(t *testing.T) {
	input := `37 36 0:34 / /work rw,nosuid,nodev,noexec - tmpfs tmpfs rw
`

	if err := VerifyRootReadOnlyMountInfo(strings.NewReader(input)); err == nil {
		t.Fatal("expected missing root mount to be rejected")
	}
}
