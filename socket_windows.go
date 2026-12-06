package main

import "syscall"

func configureSocket(fd uintptr, _ int, ipv6, broadcast bool) error {
	if broadcast && !ipv6 {
		return syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}
	return nil
}

func processAlive(pid int) bool {
	return pid > 0
}
