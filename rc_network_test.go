package mist

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRCWindowsClient runs the real Windows engine against this checkout.
// The separately maintained client is opt-in. The overlay, workspace and
// executable are temporary; the client's checkout is not the build target.
func TestRCWindowsClient(t *testing.T) {
	core := os.Getenv("MIST_RC_CLIENT_CORE")
	if core == "" {
		t.Skip("set MIST_RC_CLIENT_CORE to the trusted Windows client's core directory")
	}
	if runtime.GOOS != "windows" {
		t.Fatal("MIST_RC_CLIENT_CORE requires a Windows runner")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	old := ""
	if baseline := os.Getenv("MIST_RC_LEGACY_CORE"); baseline != "" {
		old = buildRCClient(t, ctx, baseline, true)
	}
	cmd := exec.CommandContext(ctx, buildRCClient(t, ctx, core, false), "-test.timeout=120s", "-test.v", "-test.run=^TestMistRCNetwork$")
	cmd.Env = append(os.Environ(), "MIST_RC_LEGACY_BINARY="+old)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatalf("Windows engine test: %v", err)
	}
	if !strings.Contains(string(output), "--- PASS: TestMistRCNetwork (") {
		t.Fatal("overlay did not run")
	}
}

func buildRCClient(t *testing.T, ctx context.Context, core string, legacy bool) string {
	t.Helper()
	core, err := filepath.Abs(core)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(tmp, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	src := filepath.Join(root, "testdata", "rc_client_windows_test.go")
	dst := filepath.Join(core, "internal", "engine", "zz_mist_rc_windows_test.go")
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("overlay path is not free: %s", dst)
	}
	replace := map[string]string{dst: src}
	if legacy {
		// The pre-device Windows engine predates the module rename.
		// Remap only its import prefix in temporary files, never in the
		// client checkout. Both engines exercise this checkout of Mist.
		for i, rel := range []string{"engine/mist_windows.go", "engine/mist_windows_test.go", "engine/mist_loss_windows_test.go", "diag/mist_windows.go"} {
			path := filepath.Join(core, "internal", rel)
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			mapped := remapMistImports(t, string(body), "github.com/mistgate/mist")
			replace[path] = write(fmt.Sprintf("legacy_%d.go", i), []byte(mapped))
		}
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimPrefix(runtime.Version(), "go")
	// Absolute workspace paths must use native Windows separators.
	work := write("go.work", []byte(fmt.Sprintf("go %s\nuse (\n %q\n %q\n)\n", version, root, core)))
	exe := filepath.Join(tmp, "engine.test.exe")
	args := []string{"test", "-c", "-o", exe, "-tags=mistv1", "-overlay=" + write("overlay.json", overlay), "./internal/engine"}
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go.exe"), args...)
	cmd.Dir = core
	cmd.Env = append(os.Environ(), "GOWORK="+work, "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off", "GOFLAGS=-buildvcs=false")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Windows engine: %v\n%s", err, output)
	}
	return exe
}
