//go:build !darwin && !windows

package main

import "syscall"

func configureSocket(fd uintptr, _ int, broadcast bool) error {
	if broadcast {
		return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}
	return nil
}
