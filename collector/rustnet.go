package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// findRustNet looks on the PATH, beside this program, and where its installers put it.
func findRustNet() (path, version string, err error) {
	name := "rustnet"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path, err = exec.LookPath(name)
	if err != nil {
		places := []string{"/opt/homebrew/bin/rustnet", "/usr/local/bin/rustnet", "/Applications/Rustnet.app/Contents/MacOS/rustnet"}
		if runtime.GOOS == "windows" {
			places = []string{filepath.Join(os.Getenv("ProgramFiles"), "Rustnet", name), filepath.Join(os.Getenv("ProgramFiles"), "Rustnet", "bin", name)}
		}
		if self, e := os.Executable(); e == nil {
			places = append([]string{filepath.Join(filepath.Dir(self), name)}, places...)
		}
		path = ""
		for _, p := range places {
			if st, e := os.Stat(p); e == nil && !st.IsDir() {
				path = p
				break
			}
		}
	}
	if path == "" {
		how := map[string]string{
			"darwin":  "brew install rustnet",
			"windows": "winget install --id domcyrus.RustNet --exact\nand Npcap from https://npcap.com",
		}[runtime.GOOS]
		if how == "" {
			how = "see https://github.com/domcyrus/rustnet/blob/main/INSTALL.md"
		}
		return "", "", errors.New("this needs RustNet 1.8 or newer, which isn't installed. To get it:\n" + how)
	}
	if path, err = filepath.Abs(path); err != nil {
		return "", "", err
	}
	b, err := exec.Command(path, "--version").CombinedOutput()
	version = strings.TrimSpace(string(b))
	m := regexp.MustCompile(`(\d+)\.(\d+)\.\d+`).FindStringSubmatch(version)
	if m == nil {
		return "", "", fmt.Errorf("%s doesn't run properly: %v %s", path, err, version)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 1 || major == 1 && minor < 8 {
		return "", "", fmt.Errorf("this needs RustNet 1.8 or newer, and %s is %s", path, m[0])
	}
	return path, m[0], nil
}

type recording struct {
	cmd         *exec.Cmd
	stdin       io.Closer
	ready, done chan struct{}
	once        sync.Once
	mu          sync.Mutex
	said        bytes.Buffer
	live        bool // pass RustNet's (and sudo's) messages straight on until recording begins
	err         error
}

// Write takes RustNet's error output.
func (r *recording) Write(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.live {
		os.Stderr.Write(b)
	} else if r.said.Len() < 1<<16 {
		r.said.Write(b)
	}
	return len(b), nil
}

func (r *recording) why() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := strings.TrimSpace(r.said.String()); s != "" {
		return " It said:\n" + s
	}
	return ""
}

// startRustNet runs it without its screen. It stops when its input closes, which works the same on every system and
// needs no permission to signal a program running as root.
func startRustNet(path, capture string, extra []string) (*recording, error) {
	args := append([]string{"--headless", "--stop-on-stdin-close", "--output", "jsonl-delta", "--pcap-export", capture}, extra...)
	path, args = asRoot(path, args)
	r := &recording{cmd: exec.Command(path, args...), ready: make(chan struct{}), done: make(chan struct{}), live: true}
	r.cmd.Stderr = r
	in, err := r.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	r.stdin = in
	stdout, err := r.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := r.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		// The first line it prints means capture is running. The rest is a live view nobody needs here.
		br := bufio.NewReader(stdout)
		if _, err := br.ReadByte(); err == nil {
			r.mu.Lock()
			r.live = false
			r.mu.Unlock()
			close(r.ready)
			io.Copy(io.Discard, br)
		}
		r.err = r.cmd.Wait()
		close(r.done)
	}()
	return r, nil
}

func (r *recording) finish() error {
	r.once.Do(func() { r.stdin.Close() })
	select {
	case <-r.done:
		return nil // how it exited matters less than whether the recording is there, which is checked next
	case <-time.After(45 * time.Second):
		r.cmd.Process.Kill()
		return errors.New("RustNet didn't stop when asked")
	}
}
