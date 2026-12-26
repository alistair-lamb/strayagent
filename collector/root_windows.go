package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Windows has no sudo to lean on. An administrator window is what lets RustNet follow short-lived programs.
func asRoot(path string, args []string) (string, []string) {
	if !elevated() {
		fmt.Println("This window isn't running as administrator, so some connections may be missing their program's name.")
	}
	return path, args
}

func handOver(string)       {}
func takeOver(string) error { return nil }

func elevated() bool {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()
	const tokenElevation = 20
	var on, n uint32
	err = syscall.GetTokenInformation(token, tokenElevation, (*byte)(unsafe.Pointer(&on)), uint32(unsafe.Sizeof(on)), &n)
	return err == nil && on != 0
}
