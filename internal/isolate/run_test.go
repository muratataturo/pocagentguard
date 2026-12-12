package isolate

import (
	"os"
	"testing"
)

func TestSnapshotScope(t *testing.T) {
	t.Chdir(t.TempDir())
	for path, value := range map[string]string{"app.go": "package main", "private.txt": "demo@example.invalid", ".env": "hidden"} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("app.go", "link"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../outside", "link", "private.txt", ".env", "/etc/hosts", "folder/../app.go"} {
		if _, err := snapshot(".", []string{path}); err == nil {
			t.Fatal(path)
		}
	}
	if _, err := snapshot(".", []string{"app.go"}); err != nil {
		t.Fatal(err)
	}
}
