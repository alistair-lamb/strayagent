package main

import (
	"bytes"
	"encoding/binary"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// macOS hands over the whole process table in one call (sysctl kern.proc.all), as a row of these. The layout is Apple's
// struct kinfo_proc, the same on both kinds of Mac.
const (
	rowSize   = 648
	atStart   = 0 // seconds, then microseconds
	atPID     = 40
	atName    = 243
	nameSize  = 17
	atParent  = 560
	ctlKern   = 1
	kernProc  = 14
	allOfThem = 0
)

func listProcesses(_ map[int]*process, _ time.Time) ([]process, error) {
	if b, err := processTable(); err == nil && len(b) >= rowSize && len(b)%rowSize == 0 {
		out := make([]process, 0, len(b)/rowSize)
		for ; len(b) >= rowSize; b = b[rowSize:] {
			num := func(at int) int { return int(int32(binary.LittleEndian.Uint32(b[at:]))) }
			name, _, _ := bytes.Cut(b[atName:atName+nameSize], []byte{0})
			out = append(out, process{PID: num(atPID), PPID: num(atParent), Name: string(name),
				birth: int64(binary.LittleEndian.Uint64(b[atStart:]))*1e6 + int64(num(atStart+8))})
		}
		return out, nil
	}
	return psProcesses()
}

func processTable() ([]byte, error) {
	mib := [4]int32{ctlKern, kernProc, allOfThem, 0}
	for try := 0; ; try++ {
		size := uintptr(0)
		if _, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), 0, uintptr(unsafe.Pointer(&size)), 0, 0); e != 0 {
			return nil, e
		}
		size += 64 * rowSize // some may start before the second call
		b := make([]byte, size)
		_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, 0)
		if e == 0 {
			return b[:size], nil
		}
		if e != syscall.ENOMEM || try > 3 {
			return nil, e
		}
	}
}

// The slow way, in case Apple ever changes the table.
func psProcesses() ([]process, error) {
	b, err := exec.Command("/bin/ps", "-axo", "pid=,ppid=,ucomm=").Output()
	if err != nil {
		return nil, err
	}
	var out []process
	for _, l := range bytes.Split(b, []byte("\n")) {
		f := bytes.Fields(l)
		if len(f) < 3 {
			continue
		}
		pid, _ := strconv.Atoi(string(f[0]))
		ppid, _ := strconv.Atoi(string(f[1]))
		out = append(out, process{PID: pid, PPID: ppid, Name: string(bytes.Join(f[2:], []byte(" "))), birth: int64(ppid)})
	}
	return out, nil
}
