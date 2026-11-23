package main

import "syscall"

func configureSocket(fd uintptr, _ int, broadcast bool) error {
	if broadcast {
		return syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}
	return nil
}
