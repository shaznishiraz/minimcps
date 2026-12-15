package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shaznishiraz/minimcps/internal/secrets"
)

var key = bytes.Repeat([]byte{7}, 32)

func writeLog(t *testing.T, n int) string {
	t.Helper()
	l, err := Open(t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := l.Append(Event{Agent: "a", Tool: "pg_query", Decision: "auto", Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	// Windows has no Unix permission bits; there the file inherits the
	// owner-only ACL of the user's profile folder.
	if fi, _ := os.Stat(l.Path()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("audit file mode %v, want 0600", fi.Mode().Perm())
	}
	return l.Path()
}

func TestVerifyGood(t *testing.T) {
	n, err := VerifyFile(writeLog(t, 3), key)
	if err != nil || n != 3 {
		t.Fatalf("got %d, %v", n, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	path := writeLog(t, 3)
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	edited := strings.Replace(string(raw), `"outcome":"ok"`, `"outcome":"denied"`, 1)
	removed := lines[0] + "\n" + lines[2] + "\n"
	reordered := lines[1] + "\n" + lines[0] + "\n" + lines[2] + "\n"
	for name, body := range map[string]string{"edited": edited, "removed": removed, "reordered": reordered} {
		if _, err := Verify(strings.NewReader(body), key); err == nil {
			t.Errorf("%s log verified, want failure", name)
		}
	}
	if _, err := Verify(strings.NewReader(string(raw)), bytes.Repeat([]byte{8}, 32)); err == nil {
		t.Error("wrong key verified, want failure")
	}
}

func TestLoadOrCreateKeyIsStable(t *testing.T) {
	s := secrets.NewMemory()
	a, err := LoadOrCreateKey(s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := LoadOrCreateKey(s)
	if !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatal("key changed between loads")
	}
}

func TestArgsTruncated(t *testing.T) {
	l, _ := Open(t.TempDir(), key)
	defer l.Close()
	if err := l.Append(Event{Args: strings.Repeat("x", 10000)}); err != nil {
		t.Fatal(err)
	}
	ev, _ := Recent(filepath.Dir(l.Path()), 1)
	if len(ev) != 1 || len(ev[0].Args) > maxArgs+20 {
		t.Fatalf("args not truncated: %d", len(ev[0].Args))
	}
}
