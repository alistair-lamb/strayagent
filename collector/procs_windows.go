package main

import (
	"syscall"
	"time"
	"unsafe"
)

func listProcesses(_ map[int]*process, _ time.Time) ([]process, error) {
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(h)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []process
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		// No start time comes with this list. The parent stands in for it: a reused ID nearly always has another one.
		out = append(out, process{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Name: syscall.UTF16ToString(e.ExeFile[:]), birth: int64(e.ParentProcessID)})
	}
	return out, nil
}
