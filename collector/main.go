// strayagent-collect records one agent session into a single zip for strayagent: the traffic and the program behind each
// connection (from RustNet), and the agent's own log of the same stretch of time, cut down to its tool calls.
// The same program on macOS, Windows and Linux. It sends nothing anywhere.
//
//	strayagent-collect                  record until you press Enter or Ctrl+C
//	strayagent-collect -for 10m         stop by itself
//	strayagent-collect -logs DIR        look for Claude Code logs here too (repeatable)
//	strayagent-collect -- -i any        everything after -- goes to RustNet
//
// Copyright (c) 2026 Alistair Lamb · MIT License
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var version = "dev" // set by tools/build_collector.py

// Logged this long before the recording still counts: a key read shortly before is what makes a connection suspicious.
const lookBack = 10 * time.Minute

// RustNet writes every packet whole while it records, and that is only cut down at the end. Stop before it fills the disk.
const mostRaw = 10 << 30

type dirs []string

func (d *dirs) String() string     { return strings.Join(*d, ", ") }
func (d *dirs) Set(v string) error { *d = append(*d, v); return nil }

func main() {
	var logs dirs
	length := flag.Duration("for", 0, "stop after this long, for example 10m (default: when you press Enter or Ctrl+C)")
	out := flag.String("o", "", "the file to write (default: strayagent-<date>-<time>.zip here)")
	flag.Var(&logs, "logs", "another folder with Claude Code logs in it (repeatable)")
	show := flag.Bool("version", false, "print the version")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "strayagent-collect %s\nRecords an agent session into one zip for strayagent.\n\nUsage: strayagent-collect [options] [-- RustNet options]\n\n", version)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *show {
		fmt.Println("strayagent-collect", version)
		return
	}
	if err := run(*length, *out, logs, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "strayagent-collect:", err)
		os.Exit(1)
	}
}

func run(length time.Duration, out string, logs dirs, extra []string) error {
	if len(extra) > 0 && !strings.HasPrefix(extra[0], "-") {
		return fmt.Errorf("don't know what %q means. See -help", extra[0])
	}
	rustnet, rustnetVersion, err := findRustNet()
	if err != nil {
		return err
	}
	if out == "" {
		out = "strayagent-" + time.Now().Format("20060102-150405") + ".zip"
	}
	// Claim the file first, so a folder that can't be written to is known before the session, not after it.
	zf, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	finished := false
	defer func() {
		zf.Close()
		if !finished {
			os.Remove(out)
		}
	}()
	tmp, err := os.MkdirTemp("", "strayagent-")
	if err != nil {
		return err
	}
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return err
	}
	handOver(tmp) // when this whole program was started with sudo, RustNet drops to your own account and must be able to write here
	capture := filepath.Join(tmp, "capture.pcap")

	stop := make(chan os.Signal, 4)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP) // SIGHUP: the terminal was closed
	rec, err := startRustNet(rustnet, capture, extra)
	if err != nil {
		os.RemoveAll(tmp)
		return err
	}
	select {
	case <-rec.ready:
	case <-rec.done:
		os.RemoveAll(tmp)
		return fmt.Errorf("RustNet stopped before it began recording.%s", rec.why())
	case <-stop:
		rec.finish()
		os.RemoveAll(tmp)
		return errors.New("stopped before recording began")
	}
	began := time.Now()
	kin := watchProcesses()
	fmt.Println("Recording. Use your agent as usual, then come back here and press Enter (or Ctrl+C) to stop.")

	var timer <-chan time.Time
	if length > 0 {
		timer = time.After(length)
	}
	enter := make(chan struct{})
	go func() {
		// No input at all ends at once and means nothing. Input that ends later means the terminal is gone: stop and save.
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err == nil || time.Since(began) > time.Second {
			close(enter)
		}
	}()
	early, full := false, false
	check := time.NewTicker(5 * time.Second)
	defer check.Stop()
	for going := true; going; {
		going = false
		select {
		case <-stop:
		case <-enter:
		case <-timer:
		case <-rec.done:
			early = true
		case <-check.C:
			st, err := os.Stat(capture)
			full = err == nil && st.Size() > mostRaw
			going = !full
		}
	}
	ended := time.Now()
	kin.finish()
	fmt.Println("\nStopping...")
	if err := rec.finish(); err != nil {
		return fmt.Errorf("%w\nWhat was recorded is still in %s", err, tmp)
	}
	if err := takeOver(tmp); err != nil {
		return fmt.Errorf("the recording belongs to root and couldn't be handed to you: %w\nIt's still in %s", err, tmp)
	}
	if st, err := os.Stat(capture); err != nil || st.Size() < 24 {
		return fmt.Errorf("RustNet left no recording.%s", rec.why())
	}

	w := zip.NewWriter(zf)
	for _, name := range []string{"capture.pcap", "capture.pcap.connections.jsonl"} {
		copyIn := io.Copy
		if name == "capture.pcap" {
			copyIn = func(dst io.Writer, src io.Reader) (int64, error) { return 0, slim(src, dst) }
		}
		if err := addFile(w, filepath.Join(tmp, name), name, copyIn); err != nil {
			return fmt.Errorf("%w\nThe recording is still in %s", err, tmp)
		}
	}
	var started bytes.Buffer
	err = kin.write(&started)
	if err == nil {
		err = addBytes(w, "processes.jsonl", started.Bytes())
	}
	if err != nil {
		return fmt.Errorf("%w\nThe recording is still in %s", err, tmp)
	}
	calls, sessions, linux, problems := addLogs(w, logFolders(logs), began.Add(-lookBack), ended)
	about, _ := json.MarshalIndent(map[string]any{
		"strayagent_collect": version, "rustnet": rustnetVersion, "system": runtime.GOOS + "/" + runtime.GOARCH,
		"began": began.UTC(), "ended": ended.UTC(), "sessions": sessions, "tool_calls": calls, "stopped_early": early,
	}, "", "  ")
	if err = addBytes(w, "about.json", about); err == nil {
		err = w.Close()
	}
	if err == nil {
		err = zf.Close()
	}
	if err != nil {
		return fmt.Errorf("%w\nThe recording is still in %s", err, tmp)
	}
	finished = true
	os.RemoveAll(tmp)

	if early {
		fmt.Printf("RustNet stopped by itself after %s, so the recording ends there.%s\n", ended.Sub(began).Round(time.Second), rec.why())
	}
	if full {
		fmt.Println("Stopped because this machine moved 10 GB of traffic. Everything up to then is saved.")
	}
	if kin.err != nil {
		fmt.Println("Couldn't keep track of what started what, so quick programs may show as \"Can't tell\":", kin.err)
	}
	for _, p := range problems {
		fmt.Println("Couldn't read a log:", p)
	}
	size := int64(0)
	if st, err := os.Stat(out); err == nil {
		size = st.Size()
	}
	fmt.Printf("%s: %.2f MB, %s, %d tool calls from %d agent sessions.\n", out, float64(size)/1e6, ended.Sub(began).Round(time.Second), calls, sessions)
	if linux && runtime.GOOS == "windows" {
		fmt.Println("Your agent ran inside WSL, and Windows can't see which program in there makes a connection. For a full picture, run strayagent-collect-linux-x64 inside WSL instead.")
	}
	if calls == 0 {
		fmt.Println("No Claude Code tool calls were logged in that time. If your agent runs inside WSL, run the Linux strayagent-collect in there. If its logs are in another folder, say where with -logs.")
	}
	fmt.Println("Open it in strayagent. It holds your traffic and the agent's commands, so treat it as private.")
	return nil
}

func addFile(w *zip.Writer, path, name string, copyIn func(io.Writer, io.Reader) (int64, error)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
	if err != nil {
		return err
	}
	_, err = copyIn(z, f)
	return err
}

func addBytes(w *zip.Writer, name string, b []byte) error {
	z, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
	if err == nil {
		_, err = z.Write(b)
	}
	return err
}
