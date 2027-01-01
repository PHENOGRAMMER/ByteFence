//go:build linux && amd64

package orchestrator

import (
	"testing"

	"github.com/phenogrammer/bytefence/supervisor/internal/runner"
)

func TestConvertResultPreservesOOMKilled(t *testing.T) {
	tests := []struct {
		name      string
		oomKilled bool
	}{
		{
			name:      "OOM kill detected",
			oomKilled: true,
		},
		{
			name:      "no OOM kill",
			oomKilled: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := runner.Result{
				OOMKilled: test.oomKilled,
			}

			result := convertResult(input)

			if result.OOMKilled != test.oomKilled {
				t.Fatalf(
					"OOMKilled = %t, want %t",
					result.OOMKilled,
					test.oomKilled,
				)
			}
		})
	}
}
