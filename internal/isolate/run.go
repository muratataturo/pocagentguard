// Package isolate runs untrusted code on a disposable, explicit file snapshot.
package isolate

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/muratataturo/pocagentguard/internal/detector"
)

// No mutable tags, implicit pulls, bind mounts, host credentials or sockets.
const Image = "golang@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191"

func snapshot(root string, files []string) (*bytes.Buffer, error) {
	if len(files) == 0 || len(files) > 1024 {
		return nil, fmt.Errorf("select 1 to 1024 regular files")
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var data bytes.Buffer
	w := tar.NewWriter(&data)
	seen := map[string]bool{}
	for _, name := range files {
		if !fs.ValidPath(name) || name == "." || seen[name] || strings.ContainsAny(name, "\\\r\n") || detector.IsSensitiveFilePath(name) || detector.IsGuardPath(name) {
			return nil, fmt.Errorf("invalid, sensitive or duplicate input")
		}
		seen[name] = true
		for path := name; path != "."; path = filepath.Dir(path) {
			if strings.HasPrefix(filepath.Base(path), ".") {
				return nil, fmt.Errorf("hidden inputs excluded")
			}
			info, err := r.Lstat(path)
			if err != nil || info.Mode()&os.ModeSymlink != 0 || (path == name && !info.Mode().IsRegular()) {
				return nil, fmt.Errorf("expected regular file without symlinks")
			}
		}
		f, err := r.Open(name)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
		f.Close()
		if err != nil || len(b) > 4<<20 || data.Len()+len(b) > 32<<20 || bytes.IndexByte(b, 0) >= 0 {
			return nil, fmt.Errorf("unreadable, binary or oversized input")
		}
		if findings, _ := detector.DetectAndMaskPIISecrets(string(b)); len(findings) > 0 {
			return nil, fmt.Errorf("sensitive input excluded")
		}
		if err = w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b))}); err != nil {
			return nil, err
		}
		if _, err = w.Write(b); err != nil {
			return nil, err
		}
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return &data, nil
}

type boundedOutput struct{ data bytes.Buffer }

func (w *boundedOutput) Write(p []byte) (int, error) {
	if w.data.Len()+len(p) > 1<<20 {
		return 0, fmt.Errorf("output limit exceeded")
	}
	return w.data.Write(p)
}

func Run(files, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("missing command")
	}
	data, err := snapshot(".", files)
	if err != nil {
		return err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	name := "agentguard-" + hex.EncodeToString(id[:])
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	opts := []string{
		"run", "--pull=never", "--rm", "--name", name, "-i",
		"--network=none", "--read-only", "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--pids-limit=128", "--memory=1g", "--cpus=2", "--log-driver=none",
		"--tmpfs=/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777", "--workdir=/tmp",
		"--env=HOME=/tmp", "--env=GOPROXY=off", "--env=GOTOOLCHAIN=local",
		"--entrypoint=/bin/sh", Image, "-ec", `mkdir work; cd work; tar xf -; exec "$@"`, "agentguard",
	}
	cmd := exec.CommandContext(ctx, "docker", append(opts, args...)...)
	var buf boundedOutput
	cmd.Stdin = data
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err = cmd.Run()
	if ctx.Err() != nil {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if e := exec.CommandContext(cleanup, "docker", "rm", "-f", name).Run(); e != nil {
			return fmt.Errorf("timeout, verify removal of %s", name)
		}
		return ctx.Err()
	}
	_, masked := detector.DetectAndMaskPIISecrets(buf.data.String())
	if _, e := io.WriteString(out, masked); e != nil {
		return e
	}
	return err
}
