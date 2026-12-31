//go:build linux && amd64

package launcher

import "testing"

func TestStartInCgroupRejectsNilCgroup(t *testing.T) {
	_, err := StartInCgroup(nil, NamespaceConfig{})
	if err == nil {
		t.Fatal("expected nil cgroup to be rejected")
	}
}
