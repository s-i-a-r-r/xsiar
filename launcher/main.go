// XSIAR desktop installer and CLI dispatcher. No admin rights or global pip.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

//go:embed bootstrap.json runtime.lock xsiar-*.whl
var assets embed.FS

type source struct {
	URL    string
	SHA256 string
}

func tool(raw []byte, checksum string, name string) ([]byte, error) {
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != checksum {
		return nil, errors.New("installer checksum mismatch")
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	for _, entry := range z.File {
		if path.Base(entry.Name) != name || !strings.HasSuffix(entry.Name, ".data/scripts/"+name) {
			continue
		}
		if entry.UncompressedSize64 > 128<<20 {
			return nil, errors.New("unexpected installer size")
		}
		reader, err := entry.Open()
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		return io.ReadAll(reader)
	}
	return nil, errors.New("missing installer")
}
func fetch() ([]byte, error) {
	var sources map[string]source
	b, err := assets.ReadFile("bootstrap.json")
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &sources); err != nil {
		return nil, err
	}
	src, ok := sources[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return nil, errors.New("unsupported target")
	}
	c := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get(src.URL)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("installer download returned %s", r.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	return tool(raw, src.SHA256, exe("uv"))
}
func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}
func environment() []string {
	env := []string{}
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(strings.ToUpper(v), "=")
		if strings.HasPrefix(k, "UV_") || strings.HasPrefix(k, "PYTHON") || strings.HasPrefix(k, "PIP_") || k == "VIRTUAL_ENV" || k == "QT_PLUGIN_PATH" || k == "QT_QPA_PLATFORM_PLUGIN_PATH" {
			continue
		}
		env = append(env, v)
	}
	return env
}
func child(ctx context.Context, dir, program string, args ...string) error {
	c := exec.CommandContext(ctx, program, args...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	c.Dir = dir
	c.Env = environment()
	if dir != "" {
		c.Env = append(c.Env, "UV_PYTHON_INSTALL_DIR="+filepath.Join(dir, "python"), "UV_LINK_MODE=copy", "UV_NO_PROGRESS=1")
	}
	return c.Run()
}
func private(dir string) error {
	for _, d := range []string{filepath.Dir(dir), dir} {
		st, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && st.Mode().Perm()&0022 != 0) {
			return fmt.Errorf("expected private installation directory: %s", d)
		}
	}
	return nil
}

func setup(dir, python, wheel string, app, lock []byte) error {
	fmt.Fprintln(os.Stderr, "Setting up XSIAR for this account. Downloading Python and desktop libraries from GitHub and PyPI.")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := private(dir); err != nil {
		return err
	}
	gate := filepath.Join(dir, "install.lock")
	if err := os.Mkdir(gate, 0700); err != nil {
		return fmt.Errorf("setup already running or interrupted in %s: %w", dir, err)
	}
	defer os.Remove(gate)
	installer, err := fetch()
	if err != nil {
		return err
	}
	uv := filepath.Join(dir, exe("uv"))
	defer os.Remove(uv)
	if err = os.WriteFile(uv, installer, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, wheel), app, 0600); err != nil {
		return err
	}
	pins := fmt.Sprintf("./%s --hash=sha256:%x\n%s", wheel, sha256.Sum256(app), lock)
	if err = os.WriteFile(filepath.Join(dir, "deps.txt"), []byte(pins), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err = child(ctx, dir, uv, "venv", "--no-config", "--no-project", "--managed-python", "--python", "3.12.16", "--clear", "env"); err != nil {
		return err
	}
	args := []string{"pip", "install", "--no-config", "--python", python, "--require-hashes", "--no-deps", "-r", "deps.txt"}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "amd64" {
		fmt.Fprintln(os.Stderr, "Intel Mac requires a local Rust toolchain, Xcode command line tools and an OpenSSL development installation.")
		args = append(args, "--no-binary", "cryptography", "--no-binary", "bcrypt")
	} else {
		args = append(args, "--only-binary", ":all:")
	}
	if err = child(ctx, dir, uv, args...); err != nil {
		return err
	}
	if err = child(ctx, dir, uv, "pip", "check", "--no-config", "--python", python); err != nil {
		return err
	}
	if err = child(ctx, dir, python, "-I", "-c", "from xsiar import desktop, capture, ssh; import bcrypt, zstandard"); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ready"), []byte(wheel), 0600)
}
func run() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" && filepath.IsAbs(os.Getenv("LOCALAPPDATA")) {
		home = os.Getenv("LOCALAPPDATA")
	}
	files, err := assets.ReadDir(".")
	if err != nil {
		return err
	}
	wheel := ""
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".whl") {
			if wheel != "" {
				return errors.New("multiple builds")
			}
			wheel = f.Name()
		}
	}
	app, err := assets.ReadFile(wheel)
	if err != nil {
		return err
	}
	lock, err := assets.ReadFile("runtime.lock")
	if err != nil {
		return err
	}
	digest := sha256.Sum256(append(app, lock...))
	id := fmt.Sprintf("%s-%s-%x", strings.Split(wheel, "-")[1], runtime.GOARCH, digest[:12])
	dir := filepath.Join(home, ".xsiar-desktop", runtime.GOOS+"-"+id)
	sub := "bin"
	if runtime.GOOS == "windows" {
		sub = "Scripts"
	}
	python := filepath.Join(dir, "env", sub, exe("python"))
	if !filepath.IsAbs(dir) {
		return errors.New("invalid home directory")
	}
	if _, e := os.Lstat(dir); e == nil {
		if e = private(dir); e != nil {
			return e
		}
	}
	if b, e := os.ReadFile(filepath.Join(dir, "ready")); e != nil || string(b) != wheel {
		if err = setup(dir, python, wheel, app, lock); err != nil {
			return err
		}
	}
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--desktop-check" {
		return child(context.Background(), "", python, "-I", "-c", "from xsiar.desktop import QApplication,Window; a=QApplication([]); w=Window(); w.show(); a.processEvents(); print(w.windowTitle()); w.close()")
	}
	if len(args) == 0 {
		args = []string{"gui"}
	}
	return child(context.Background(), "", python, append([]string{"-I", "-m", "xsiar"}, args...)...)
}
func main() {
	if err := run(); err != nil {
		if e, ok := err.(*exec.ExitError); !ok || len(os.Args) == 1 {
			fmt.Fprintln(os.Stderr, "XSIAR:", err)
		} else {
			os.Exit(e.ExitCode())
		}
		if runtime.GOOS == "windows" && len(os.Args) == 1 {
			fmt.Fprintln(os.Stderr, "Press Enter to close.")
			fmt.Scanln()
		}
		os.Exit(1)
	}
}
