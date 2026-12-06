package main

import "syscall"

const (
	darwinIPBoundIF   = 25  // IP_BOUND_IF
	darwinIPv6BoundIF = 125 // IPV6_BOUND_IF
)

func configureSocket(fd uintptr, index int, ipv6, broadcast bool) error {
	if index != 0 {
		// IP_BOUND_IF / IPV6_BOUND_IF scopes routing to the selected macOS interface.
		level, opt := syscall.IPPROTO_IP, darwinIPBoundIF
		if ipv6 {
			level, opt = syscall.IPPROTO_IPV6, darwinIPv6BoundIF
		}
		if err := syscall.SetsockoptInt(int(fd), level, opt, index); err != nil {
			return err
		}
	}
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
