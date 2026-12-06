//go:build !darwin && !windows

package main

import "syscall"

func configureSocket(fd uintptr, _ int, ipv6, broadcast bool) error {
	if broadcast && !ipv6 {
		return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}
	return nil
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
