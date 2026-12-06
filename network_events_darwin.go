package main

import (
	"context"
	"encoding/binary"
	"log"
	"os"
	"syscall"
	"time"
)

func hasNetworkChange(packet []byte) bool {
	for len(packet) >= 4 {
		size := int(binary.NativeEndian.Uint16(packet))
		if size < 4 || size > len(packet) {
			return false
		}
		if packet[2] == syscall.RTM_VERSION {
			switch packet[3] {
			case syscall.RTM_IFINFO, syscall.RTM_IFINFO2, syscall.RTM_NEWADDR, syscall.RTM_DELADDR:
				return true
			}
		}
		packet = packet[size:]
	}
	return false
}

func watchNetworkChanges(ctx context.Context, changes *networkChanges) {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		log.Printf("network notifications: %v", err)
		return
	}
	syscall.CloseOnExec(fd)
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		log.Printf("network notifications: %v", err)
		return
	}
	socket := os.NewFile(uintptr(fd), "route")
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()

	// Link and address changes can arrive together while the interface settles.
	var debounce *time.Timer
	defer func() {
		if debounce != nil {
			debounce.Stop()
		}
	}()
	const settleTime = 200 * time.Millisecond
	buffer := make([]byte, 16*1024)
	for {
		n, err := socket.Read(buffer)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("network notifications: %v", err)
			}
			return
		}
		if hasNetworkChange(buffer[:n]) {
			invalidateThunderboltInterfaceCache()
			if debounce == nil {
				debounce = time.AfterFunc(settleTime, changes.notify)
			} else {
				debounce.Reset(settleTime)
			}
		}
	}
}
