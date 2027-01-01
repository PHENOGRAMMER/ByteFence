package cgroups

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var requiredControllers = []string{
	"cpu",
	"memory",
	"pids",
}

const (
	defaultPollInterval = 10 * time.Millisecond
	cgroupDirectoryMode = 0755
)

// filesystem isolates cgroup operations and makes unit testing possible.
type filesystem interface {
	Mkdir(path string, perm fs.FileMode) error
	WriteFile(path string, data []byte, perm fs.FileMode) error
	ReadFile(path string) ([]byte, error)
	Remove(path string) error
}

// osFilesystem performs real filesystem operations.
type osFilesystem struct{}

func (osFilesystem) Mkdir(path string, perm fs.FileMode) error {
	return os.Mkdir(path, perm)
}

func (osFilesystem) WriteFile(
	path string,
	data []byte,
	perm fs.FileMode,
) error {
	return os.WriteFile(path, data, perm)
}

func (osFilesystem) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (osFilesystem) Remove(path string) error {
	// os.Remove removes an empty cgroup directory.
	// It does not recursively remove anything.
	return os.Remove(path)
}

// Manager creates and manages sandbox cgroups under a delegated parent.
type Manager struct {
	root string
	fs   filesystem
}

// NewManager creates a manager using the real Linux filesystem.
//
// The root must be a pre-existing delegated cgroup v2 parent.
// It must have cpu, memory and pids enabled for its children.
// The parent must not contain processes directly.
func NewManager(root string) (*Manager, error) {
	return newManager(root, osFilesystem{})
}

// newManager also permits an injected filesystem for unit testing.
func newManager(root string, fileSystem filesystem) (*Manager, error) {
	if fileSystem == nil {
		return nil, errors.New("cgroup filesystem cannot be nil")
	}

	if root == "" || !filepath.IsAbs(root) {
		return nil, errors.New("cgroup root must be an absolute path")
	}

	if filepath.Clean(root) != root || root == string(filepath.Separator) {
		return nil, errors.New("invalid cgroup root path")
	}

	controllers, err := readTokens(
		fileSystem,
		filepath.Join(root, "cgroup.controllers"),
	)
	if err != nil {
		return nil, fmt.Errorf("read available controllers: %w", err)
	}

	enabled, err := readTokens(
		fileSystem,
		filepath.Join(root, "cgroup.subtree_control"),
	)
	if err != nil {
		return nil, fmt.Errorf("read enabled controllers: %w", err)
	}

	for _, controller := range requiredControllers {
		if !controllers[controller] {
			return nil, fmt.Errorf(
				"required controller %q is unavailable",
				controller,
			)
		}

		if !enabled[controller] {
			return nil, fmt.Errorf(
				"required controller %q is not enabled for child cgroups",
				controller,
			)
		}
	}

	cgroupType, err := fileSystem.ReadFile(
		filepath.Join(root, "cgroup.type"),
	)
	if err != nil {
		return nil, fmt.Errorf("read cgroup type: %w", err)
	}

	if strings.TrimSpace(string(cgroupType)) != "domain" {
		return nil, errors.New(
			"delegated cgroup root must be a domain cgroup",
		)
	}

	processes, err := fileSystem.ReadFile(
		filepath.Join(root, "cgroup.procs"),
	)
	if err != nil {
		return nil, fmt.Errorf("inspect delegated cgroup: %w", err)
	}

	if len(strings.Fields(string(processes))) != 0 {
		return nil, errors.New(
			"delegated cgroup root must not contain direct processes",
		)
	}

	return &Manager{
		root: root,
		fs:   fileSystem,
	}, nil
}

// Create creates a new cgroup and applies all resource limits.
func (m *Manager) Create(limits Limits) (*Cgroup, error) {
	if err := limits.Validate(); err != nil {
		return nil, fmt.Errorf("invalid sandbox limits: %w", err)
	}

	id, err := generateID()
	if err != nil {
		return nil, fmt.Errorf("generate cgroup ID: %w", err)
	}

	path := filepath.Join(m.root, id)

	if err := m.fs.Mkdir(path, cgroupDirectoryMode); err != nil {
		return nil, fmt.Errorf("create cgroup: %w", err)
	}

	group := &Cgroup{
		id:   id,
		path: path,
		fs:   m.fs,
	}

	controls := []struct {
		name  string
		value string
	}{
		{
			name: "cpu.max",
			value: fmt.Sprintf(
				"%d %d",
				limits.CPUQuotaMicros,
				limits.CPUPeriodMicros,
			),
		},
		{
			name:  "memory.swap.max",
			value: strconv.FormatInt(limits.MemorySwapBytes, 10),
		},
		{
			name:  "memory.max",
			value: strconv.FormatInt(limits.MemoryBytes, 10),
		},
		{
			name:  "memory.oom.group",
			value: "1",
		},
		{
			name:  "pids.max",
			value: strconv.FormatInt(limits.PidsMax, 10),
		},
	}

	for _, control := range controls {
		controlPath := filepath.Join(path, control.name)

		if err := m.fs.WriteFile(
			controlPath,
			[]byte(control.value),
			0,
		); err != nil {
			cleanupErr := m.fs.Remove(path)

			return nil, errors.Join(
				fmt.Errorf(
					"configure cgroup control %s: %w",
					control.name,
					err,
				),
				wrapCleanupError(cleanupErr),
			)
		}
	}

	return group, nil
}

func generateID() (string, error) {
	var randomBytes [16]byte

	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", err
	}

	return hex.EncodeToString(randomBytes[:]), nil
}

func readTokens(
	fileSystem filesystem,
	path string,
) (map[string]bool, error) {
	data, err := fileSystem.ReadFile(path)
	if err != nil {
		return nil, err
	}

	result := make(map[string]bool)

	for _, token := range strings.Fields(string(data)) {
		result[strings.TrimPrefix(token, "+")] = true
	}

	return result, nil
}

// parseMemoryEvents parses Linux cgroup v2 memory.events counters.
func parseMemoryEvents(data []byte) (MemoryEvents, error) {
	var result MemoryEvents

	seen := make(map[string]bool)

	for lineNumber, line := range strings.Split(
		strings.TrimSpace(string(data)),
		"\n",
	) {
		fields := strings.Fields(line)

		if len(fields) == 0 {
			continue
		}

		if len(fields) != 2 {
			return MemoryEvents{}, fmt.Errorf(
				"invalid memory event at line %d",
				lineNumber+1,
			)
		}

		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return MemoryEvents{}, fmt.Errorf(
				"invalid counter value at line %d: %w",
				lineNumber+1,
				err,
			)
		}

		switch fields[0] {
		case "low", "high", "max", "oom", "oom_kill", "oom_group_kill":
			if seen[fields[0]] {
				return MemoryEvents{}, fmt.Errorf(
					"duplicate memory event counter %q",
					fields[0],
				)
			}

			seen[fields[0]] = true

			switch fields[0] {
			case "low":
				result.Low = value
			case "high":
				result.High = value
			case "max":
				result.Max = value
			case "oom":
				result.OOM = value
			case "oom_kill":
				result.OOMKill = value
			case "oom_group_kill":
				result.OOMGroupKill = value
			}
		}
	}

	if !seen["oom"] {
		return MemoryEvents{}, errors.New(
			"memory.events is missing the oom counter",
		)
	}

	if !seen["oom_kill"] {
		return MemoryEvents{}, errors.New(
			"memory.events is missing the oom_kill counter",
		)
	}

	return result, nil
}

func wrapCleanupError(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("cgroup cleanup after configuration failure: %w", err)
}

// MemoryEvents contains Linux cgroup v2 memory event counters.
type MemoryEvents struct {
	Low          uint64
	High         uint64
	Max          uint64
	OOM          uint64
	OOMKill      uint64
	OOMGroupKill uint64
}

// Cgroup represents one sandbox's resource-control group.
type Cgroup struct {
	id      string
	path    string
	fs      filesystem
	mu      sync.Mutex
	killed  bool
	removed bool
}

// ID returns the internally generated cgroup identifier.
func (g *Cgroup) ID() string {
	return g.id
}

// IsRemoved reports whether this cgroup has been successfully removed.
func (g *Cgroup) IsRemoved() bool {
	if g == nil {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	return g.removed
}

// MemoryEvents reads memory controller event counters.
//
// The read is synchronized with cgroup removal. Callers must read
// these counters before destroying the cgroup.
func (g *Cgroup) MemoryEvents() (MemoryEvents, error) {
	var result MemoryEvents

	if g == nil {
		return result, errors.New("cgroup cannot be nil")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.removed {
		return result, errors.New("cannot read events from a removed cgroup")
	}

	path := filepath.Join(g.path, "memory.events")

	data, err := g.fs.ReadFile(path)
	if err != nil {
		return result, fmt.Errorf("read memory events: %w", err)
	}

	result, err = parseMemoryEvents(data)
	if err != nil {
		return MemoryEvents{}, fmt.Errorf("parse memory events: %w", err)
	}

	return result, nil
}

// Start creates a process directly inside this cgroup.
//
// It uses Go's clone3-backed CLONE_INTO_CGROUP support.
// The child is assigned to the cgroup as part of process creation,
// before its executable can run.
//
// If the kernel or environment cannot support this operation,
// the method fails closed. It never falls back to starting the
// process outside the cgroup and moving it afterward.
func (g *Cgroup) Start(cmd *exec.Cmd) error {
	if cmd == nil {
		return errors.New("command cannot be nil")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.removed {
		return errors.New("cgroup has already been removed")
	}

	if g.killed {
		return errors.New("cannot start a process in a killed cgroup")
	}

	attr := &syscall.SysProcAttr{}

	if cmd.SysProcAttr != nil {
		*attr = *cmd.SysProcAttr
	}

	if attr.UseCgroupFD {
		return errors.New(
			"command already specifies a cgroup file descriptor",
		)
	}

	directory, err := os.Open(g.path)
	if err != nil {
		return fmt.Errorf("open target cgroup directory: %w", err)
	}
	defer directory.Close()

	attr.UseCgroupFD = true
	attr.CgroupFD = int(directory.Fd())

	cmd.SysProcAttr = attr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf(
			"start process atomically inside cgroup: %w",
			err,
		)
	}

	return nil
}

// AttachPausedProcess moves a process into this cgroup.
//
// SECURITY REQUIREMENT:
// The process must be held at a trusted startup barrier and must not
// have executed any untrusted code. Callers must establish that barrier
// before attaching the process. This method alone does not provide it.
func (g *Cgroup) AttachPausedProcess(pid int) error {
	if pid <= 0 {
		return errors.New("process ID must be greater than zero")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.removed {
		return errors.New("cgroup has already been removed")
	}

	if g.killed {
		return errors.New("cannot attach a process to a killed cgroup")
	}

	path := filepath.Join(g.path, "cgroup.procs")

	if err := g.fs.WriteFile(
		path,
		[]byte(strconv.Itoa(pid)),
		0,
	); err != nil {
		return fmt.Errorf("attach process %d: %w", pid, err)
	}

	return nil
}

// Kill terminates all processes in this cgroup and its descendants.
//
// It requires the cgroup v2 cgroup.kill interface.
func (g *Cgroup) Kill() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.removed {
		return errors.New("cgroup has already been removed")
	}

	if g.killed {
		return nil
	}

	path := filepath.Join(g.path, "cgroup.kill")

	if err := g.fs.WriteFile(path, []byte("1"), 0); err != nil {
		return fmt.Errorf("kill cgroup processes: %w", err)
	}

	g.killed = true

	return nil
}

// WaitEmpty waits until the cgroup and its descendants contain no processes.
func (g *Cgroup) WaitEmpty(
	ctx context.Context,
	pollInterval time.Duration,
) error {
	if pollInterval <= 0 {
		return errors.New("poll interval must be positive")
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		g.mu.Lock()

		if g.removed {
			g.mu.Unlock()
			return nil
		}

		data, err := g.fs.ReadFile(
			filepath.Join(g.path, "cgroup.events"),
		)

		g.mu.Unlock()

		if err != nil {
			return fmt.Errorf("read cgroup events: %w", err)
		}

		populated, err := parsePopulated(data)
		if err != nil {
			return err
		}

		if !populated {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-ticker.C:
		}
	}
}

// Remove removes an empty cgroup.
//
// It deliberately refuses to remove a cgroup that still contains processes.
func (g *Cgroup) Remove(
	ctx context.Context,
	pollInterval time.Duration,
) error {
	if err := g.WaitEmpty(ctx, pollInterval); err != nil {
		return fmt.Errorf("wait for empty cgroup: %w", err)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.removed {
		return errors.New("cgroup has already been removed")
	}

	// Recheck while holding the lifecycle lock.
	data, err := g.fs.ReadFile(
		filepath.Join(g.path, "cgroup.events"),
	)
	if err != nil {
		return fmt.Errorf("recheck cgroup events: %w", err)
	}

	populated, err := parsePopulated(data)
	if err != nil {
		return err
	}

	if populated {
		return errors.New("cannot remove a populated cgroup")
	}

	if err := g.fs.Remove(g.path); err != nil {
		return fmt.Errorf("remove cgroup directory: %w", err)
	}

	g.removed = true

	return nil
}

// Destroy kills the workload, waits for all processes to exit,
// and removes its cgroup.
func (g *Cgroup) Destroy(
	ctx context.Context,
	pollInterval time.Duration,
) error {
	if err := g.Kill(); err != nil {
		return err
	}

	if err := g.Remove(ctx, pollInterval); err != nil {
		return fmt.Errorf("destroy cgroup: %w", err)
	}

	return nil
}

func parsePopulated(data []byte) (bool, error) {
	found := false
	var populated bool

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)

		if len(fields) == 0 || fields[0] != "populated" {
			continue
		}

		if found || len(fields) != 2 {
			return false, errors.New(
				"invalid cgroup populated event",
			)
		}

		found = true

		switch fields[1] {
		case "0":
			populated = false

		case "1":
			populated = true

		default:
			return false, errors.New(
				"invalid cgroup populated value",
			)
		}
	}

	if !found {
		return false, errors.New(
			"cgroup.events does not contain populated",
		)
	}

	return populated, nil
}
