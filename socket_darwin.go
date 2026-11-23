package main

import "syscall"

func configureSocket(fd uintptr, index int, broadcast bool) error {
	if index != 0 {
		// IP_BOUND_IF scopes routing to the selected macOS interface.
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, index); err != nil {
			return err
		}
	}
	if broadcast {
		return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}
	return nil
}
