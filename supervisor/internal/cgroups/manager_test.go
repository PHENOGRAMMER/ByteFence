package cgroups

import (
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeFS struct {
	mu        sync.Mutex
	dirs      map[string]bool
	files     map[string][]byte
	failWrite string
}

func newFakeFS(root string) *fakeFS {
	f := &fakeFS{
		dirs:  make(map[string]bool),
		files: make(map[string][]byte),
	}

	f.dirs[root] = true

	f.files[filepath.Join(root, "cgroup.controllers")] =
		[]byte("cpu memory pids")

	f.files[filepath.Join(root, "cgroup.subtree_control")] =
		[]byte("cpu memory pids")

	f.files[filepath.Join(root, "cgroup.type")] =
		[]byte("domain")

	f.files[filepath.Join(root, "cgroup.procs")] =
		[]byte("")

	return f
}

func (f *fakeFS) Mkdir(path string, perm fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.dirs[path] {
		return fs.ErrExist
	}

	if !f.dirs[filepath.Dir(path)] {
		return fs.ErrNotExist
	}

	f.dirs[path] = true

	defaults := map[string]string{
		"cpu.max":          "max 100000",
		"memory.max":       "max",
		"memory.swap.max":  "max",
		"memory.events":    "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
		"memory.oom.group": "0",
		"pids.max":         "max",
		"cgroup.procs":     "",
		"cgroup.kill":      "",
		"cgroup.events":    "populated 0\nfrozen 0\n",
	}

	for name, value := range defaults {
		f.files[filepath.Join(path, name)] = []byte(value)
	}

	return nil
}

func (f *fakeFS) WriteFile(
	path string,
	data []byte,
	perm fs.FileMode,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if path == f.failWrite || filepath.Base(path) == f.failWrite {
		return errors.New("injected write failure")
	}

	if _, exists := f.files[path]; !exists {
		return fs.ErrNotExist
	}

	f.files[path] = append([]byte(nil), data...)

	switch filepath.Base(path) {
	case "cgroup.procs":
		if len(data) > 0 {
			f.files[filepath.Join(filepath.Dir(path), "cgroup.events")] =
				[]byte("populated 1\nfrozen 0\n")
		}

	case "cgroup.kill":
		if string(data) == "1" {
			f.files[filepath.Join(filepath.Dir(path), "cgroup.procs")] =
				[]byte("")

			f.files[filepath.Join(filepath.Dir(path), "cgroup.events")] =
				[]byte("populated 0\nfrozen 0\n")
		}
	}

	return nil
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	data, exists := f.files[path]
	if !exists {
		return nil, fs.ErrNotExist
	}

	return append([]byte(nil), data...), nil
}

func (f *fakeFS) Remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.dirs[path] {
		return fs.ErrNotExist
	}

	events := string(f.files[filepath.Join(path, "cgroup.events")])

	if strings.Contains(events, "populated 1") {
		return errors.New("fake cgroup is populated")
	}

	delete(f.dirs, path)

	for name := range f.files {
		if filepath.Dir(name) == path {
			delete(f.files, name)
		}
	}

	return nil
}

func (f *fakeFS) get(path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return string(f.files[path])
}

const testRoot = "/fake/bytefence"

func testLimits() Limits {
	return Limits{
		CPUQuotaMicros:  50000,
		CPUPeriodMicros: 100000,
		MemoryBytes:     64 * 1024 * 1024,
		MemorySwapBytes: 0,
		PidsMax:         32,
	}
}

func newTestManager(t *testing.T) (*Manager, *fakeFS) {
	t.Helper()

	fake := newFakeFS(testRoot)

	manager, err := newManager(testRoot, fake)
	if err != nil {
		t.Fatalf("Failed to create manager: %v", err)
	}

	return manager, fake
}

func TestLimitsValidation(t *testing.T) {
	tests := []struct {
		name  string
		alter func(*Limits)
	}{
		{
			name: "zero CPU quota",
			alter: func(l *Limits) {
				l.CPUQuotaMicros = 0
			},
		},
		{
			name: "invalid CPU period",
			alter: func(l *Limits) {
				l.CPUPeriodMicros = 500
			},
		},
		{
			name: "excessive CPU period",
			alter: func(l *Limits) {
				l.CPUPeriodMicros = 2000000
			},
		},
		{
			name: "zero memory",
			alter: func(l *Limits) {
				l.MemoryBytes = 0
			},
		},
		{
			name: "negative swap",
			alter: func(l *Limits) {
				l.MemorySwapBytes = -1
			},
		},
		{
			name: "zero PID limit",
			alter: func(l *Limits) {
				l.PidsMax = 0
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limits := testLimits()
			tt.alter(&limits)

			if err := limits.Validate(); err == nil {
				t.Fatal("Expected invalid limits to be rejected")
			}
		})
	}
}

func TestValidLimits(t *testing.T) {
	if err := testLimits().Validate(); err != nil {
		t.Fatalf("Expected valid limits, got: %v", err)
	}
}

func TestManagerRejectsInvalidRoot(t *testing.T) {
	fake := newFakeFS(testRoot)

	invalidRoots := []string{
		"",
		"relative/path",
		"/",
		"/fake/../bytefence",
	}

	for _, root := range invalidRoots {
		t.Run(root, func(t *testing.T) {
			if _, err := newManager(root, fake); err == nil {
				t.Fatal("Expected invalid root to be rejected")
			}
		})
	}
}

func TestManagerRequiresEnabledControllers(t *testing.T) {
	fake := newFakeFS(testRoot)

	fake.files[filepath.Join(testRoot, "cgroup.subtree_control")] =
		[]byte("cpu pids")

	if _, err := newManager(testRoot, fake); err == nil {
		t.Fatal("Expected missing memory controller to be rejected")
	}
}

func TestManagerRequiresEmptyParent(t *testing.T) {
	fake := newFakeFS(testRoot)

	fake.files[filepath.Join(testRoot, "cgroup.procs")] =
		[]byte("1234")

	if _, err := newManager(testRoot, fake); err == nil {
		t.Fatal("Expected populated parent to be rejected")
	}
}

func TestManagerRequiresDomainParent(t *testing.T) {
	fake := newFakeFS(testRoot)

	fake.files[filepath.Join(testRoot, "cgroup.type")] =
		[]byte("threaded")

	if _, err := newManager(testRoot, fake); err == nil {
		t.Fatal("Expected non-domain parent to be rejected")
	}
}

func TestCreateAppliesAllLimits(t *testing.T) {
	manager, fake := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if len(group.ID()) != 32 {
		t.Fatalf("Expected 32-character ID, got %q", group.ID())
	}

	expected := map[string]string{
		"cpu.max":          "50000 100000",
		"memory.swap.max":  "0",
		"memory.max":       "67108864",
		"memory.oom.group": "1",
		"pids.max":         "32",
	}

	for file, want := range expected {
		path := filepath.Join(group.path, file)

		if got := fake.get(path); got != want {
			t.Errorf("%s: expected %q, got %q", file, want, got)
		}
	}
}

func TestCreateRejectsInvalidLimits(t *testing.T) {
	manager, fake := newTestManager(t)

	limits := testLimits()
	limits.MemoryBytes = 0

	if _, err := manager.Create(limits); err == nil {
		t.Fatal("Expected invalid limits to be rejected")
	}

	if len(fake.dirs) != 1 {
		t.Fatal("Invalid limits must not create a cgroup")
	}
}

func TestCreateRollsBackOnWriteFailure(t *testing.T) {
	manager, fake := newTestManager(t)

	fake.failWrite = "memory.max"

	_, err := manager.Create(testLimits())

	if err == nil {
		t.Fatal("Expected injected write failure")
	}

	if len(fake.dirs) != 1 {
		t.Fatal("Expected incomplete cgroup to be removed")
	}
}

func TestCreateGeneratesUniqueIDs(t *testing.T) {
	manager, _ := newTestManager(t)

	first, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	second, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if first.ID() == second.ID() {
		t.Fatal("Expected unique cgroup identifiers")
	}
}

func TestAttachPausedProcess(t *testing.T) {
	manager, fake := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if err := group.AttachPausedProcess(1234); err != nil {
		t.Fatalf("Attach failed: %v", err)
	}

	if got := fake.get(filepath.Join(group.path, "cgroup.procs")); got != "1234" {
		t.Fatalf("Expected PID 1234, got %q", got)
	}
}

func TestAttachRejectsInvalidPID(t *testing.T) {
	manager, _ := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	for _, pid := range []int{0, -1} {
		if err := group.AttachPausedProcess(pid); err == nil {
			t.Fatalf("Expected PID %d to be rejected", pid)
		}
	}
}

func TestKillTerminatesCgroup(t *testing.T) {
	manager, fake := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if err := group.AttachPausedProcess(1234); err != nil {
		t.Fatal(err)
	}

	if err := group.Kill(); err != nil {
		t.Fatalf("Kill failed: %v", err)
	}

	if got := fake.get(filepath.Join(group.path, "cgroup.kill")); got != "1" {
		t.Fatalf("Expected cgroup.kill=1, got %q", got)
	}

	if err := group.AttachPausedProcess(5678); err == nil {
		t.Fatal("Expected attachment after kill to be rejected")
	}

	fake.failWrite = filepath.Join(group.path, "cgroup.kill")

	if err := group.Kill(); err != nil {
		t.Fatalf("Repeated kill failed: %v", err)
	}
}

func TestWaitEmptyTimesOut(t *testing.T) {
	manager, _ := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if err := group.AttachPausedProcess(1234); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	err = group.WaitEmpty(ctx, time.Millisecond)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Expected deadline exceeded, got: %v", err)
	}
}

func TestRemoveRequiresEmptyCgroup(t *testing.T) {
	manager, fake := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if err := group.AttachPausedProcess(1234); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()

	if err := group.Remove(ctx, time.Millisecond); err == nil {
		t.Fatal("Expected populated cgroup removal to fail")
	}

	if !fake.dirs[group.path] {
		t.Fatal("Populated cgroup must not be removed")
	}

	if err := group.Kill(); err != nil {
		t.Fatal(err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()

	if err := group.Remove(ctx2, time.Millisecond); err != nil {
		t.Fatalf("Remove after cleanup failed: %v", err)
	}

	if fake.dirs[group.path] {
		t.Fatal("Expected cgroup directory to be removed")
	}
}

func TestDestroyCleansUpCgroup(t *testing.T) {
	manager, fake := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if err := group.AttachPausedProcess(1234); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := group.Destroy(ctx, time.Millisecond); err != nil {
		t.Fatalf("Destroy failed: %v", err)
	}

	if fake.dirs[group.path] {
		t.Fatal("Expected cgroup directory to be removed")
	}
}

func TestParsePopulated(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    bool
		wantErr bool
	}{
		{
			name:  "empty",
			input: "populated 0\nfrozen 0\n",
			want:  false,
		},
		{
			name:  "populated",
			input: "populated 1\nfrozen 0\n",
			want:  true,
		},
		{
			name:    "missing field",
			input:   "frozen 0\n",
			wantErr: true,
		},
		{
			name:    "invalid value",
			input:   "populated 2\n",
			wantErr: true,
		},
		{
			name:    "duplicate field",
			input:   "populated 0\npopulated 1\n",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePopulated([]byte(tt.input))

			if (err != nil) != tt.wantErr {
				t.Fatalf("Unexpected error: %v", err)
			}

			if err == nil && got != tt.want {
				t.Fatalf("Expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestStartRejectsNilCommand(t *testing.T) {
	manager, _ := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	if err := group.Start(nil); err == nil {
		t.Fatal("Expected nil command to be rejected")
	}
}

func TestStartRejectsExistingCgroupFD(t *testing.T) {
	manager, _ := newTestManager(t)

	group, err := manager.Create(testLimits())
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("true")

	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    123,
	}

	err = group.Start(cmd)

	if err == nil {
		t.Fatal("Expected existing cgroup FD to be rejected")
	}
}

func TestCgroupMemoryEvents(t *testing.T) {
	root := t.TempDir()
	fake := newFakeFS(root)

	path := filepath.Join(root, "sandbox")

	if err := fake.Mkdir(path, 0755); err != nil {
		t.Fatalf("create fake cgroup: %v", err)
	}

	group := &Cgroup{
		id:   "sandbox",
		path: path,
		fs:   fake,
	}

	fake.mu.Lock()
	fake.files[filepath.Join(path, "memory.events")] = []byte(
		"low 1\n" +
			"high 2\n" +
			"max 3\n" +
			"oom 4\n" +
			"oom_kill 5\n" +
			"oom_group_kill 6\n",
	)
	fake.mu.Unlock()

	events, err := group.MemoryEvents()
	if err != nil {
		t.Fatalf("MemoryEvents() error: %v", err)
	}

	expected := MemoryEvents{
		Low:          1,
		High:         2,
		Max:          3,
		OOM:          4,
		OOMKill:      5,
		OOMGroupKill: 6,
	}

	if events != expected {
		t.Fatalf("MemoryEvents() = %+v, want %+v", events, expected)
	}
}

func TestParseMemoryEventsRejectsInvalidData(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{
			name: "missing oom",
			data: "oom_kill 0\n",
		},
		{
			name: "missing oom_kill",
			data: "oom 0\n",
		},
		{
			name: "invalid counter",
			data: "oom invalid\noom_kill 0\n",
		},
		{
			name: "duplicate counter",
			data: "oom 1\noom 2\noom_kill 0\n",
		},
		{
			name: "malformed line",
			data: "oom 0 extra\noom_kill 0\n",
		},
		{
			name: "negative counter",
			data: "oom -1\noom_kill 0\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseMemoryEvents([]byte(test.data)); err == nil {
				t.Fatal("expected invalid memory events to be rejected")
			}
		})
	}
}

func TestCgroupMemoryEventsRejectsRemovedCgroup(t *testing.T) {
	root := t.TempDir()
	fake := newFakeFS(root)

	path := filepath.Join(root, "sandbox")

	if err := fake.Mkdir(path, 0755); err != nil {
		t.Fatalf("create fake cgroup: %v", err)
	}

	group := &Cgroup{
		id:      "sandbox",
		path:    path,
		fs:      fake,
		removed: true,
	}

	if _, err := group.MemoryEvents(); err == nil {
		t.Fatal("expected removed cgroup to reject memory event reads")
	}
}

func TestCgroupMemoryEventsRejectsNilCgroup(t *testing.T) {
	var group *Cgroup

	if _, err := group.MemoryEvents(); err == nil {
		t.Fatal("expected nil cgroup to be rejected")
	}
}
