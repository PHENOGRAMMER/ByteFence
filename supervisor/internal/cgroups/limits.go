package cgroups

import (
	"errors"
	"fmt"
)

const (
	MinCPUQuotaMicros  int64 = 1000
	MinCPUPeriodMicros int64 = 1000
	MaxCPUPeriodMicros int64 = 1000000
)

// Limits defines the resource budget for one sandbox.
type Limits struct {
	// CPUQuotaMicros is the maximum CPU time per scheduling period.
	CPUQuotaMicros int64

	// CPUPeriodMicros is the CPU bandwidth scheduling period.
	CPUPeriodMicros int64

	// MemoryBytes is the maximum memory consumption.
	MemoryBytes int64

	// MemorySwapBytes is the maximum additional swap consumption.
	// Zero disables swap for the sandbox.
	MemorySwapBytes int64

	// PidsMax is the maximum number of tasks, including threads.
	PidsMax int64
}

// Validate checks whether the requested resource limits are valid.
func (l Limits) Validate() error {
	if l.CPUQuotaMicros < MinCPUQuotaMicros {
		return fmt.Errorf(
			"CPU quota must be at least %d microseconds",
			MinCPUQuotaMicros,
		)
	}

	if l.CPUPeriodMicros < MinCPUPeriodMicros ||
		l.CPUPeriodMicros > MaxCPUPeriodMicros {
		return fmt.Errorf(
			"CPU period must be between %d and %d microseconds",
			MinCPUPeriodMicros,
			MaxCPUPeriodMicros,
		)
	}

	if l.MemoryBytes <= 0 {
		return errors.New("memory limit must be greater than zero")
	}

	if l.MemorySwapBytes < 0 {
		return errors.New("swap limit cannot be negative")
	}

	if l.PidsMax <= 0 {
		return errors.New("PID limit must be greater than zero")
	}

	return nil
}
