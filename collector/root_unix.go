//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

// asRoot runs RustNet, and only RustNet, through sudo. Without root it misses which program made many connections.
func asRoot(path string, args []string) (string, []string) {
	if os.Geteuid() == 0 {
		return path, args
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return path, args
	}
	fmt.Println("RustNet needs root to see which program makes each connection, so sudo may ask for your password.")
	return sudo, append([]string{"--", path}, args...)
}

// handOver gives the folder to the person who ran sudo.
func handOver(dir string) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if os.Geteuid() == 0 && err1 == nil && err2 == nil {
		os.Chown(dir, uid, gid)
	}
}

// takeOver makes sure the recording can be read. RustNet normally hands its files over by itself.
func takeOver(dir string) error {
	for _, n := range []string{"capture.pcap", "capture.pcap.connections.jsonl"} {
		f, err := os.Open(dir + "/" + n)
		if err == nil {
			f.Close()
			continue
		}
		if !os.IsPermission(err) {
			continue
		}
		c := exec.Command("sudo", "chown", "-R", strconv.Itoa(os.Getuid()), dir)
		c.Stdin, c.Stderr = os.Stdin, os.Stderr
		return c.Run()
	}
	return nil
}
