package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net"
	"strings"
	"syscall"
	"time"
)

const discoveryPort = "42182"

type localLink struct {
	index  int
	ip     net.IP
	subnet *net.IPNet
	kind   string
}

func links() []localLink {
	interfaces, _ := net.Interfaces()
	var result []localLink
	for _, i := range interfaces {
		if i.Flags&(net.FlagUp|net.FlagBroadcast) != (net.FlagUp|net.FlagBroadcast) ||
			i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 ||
			strings.HasPrefix(i.Name, "awdl") || strings.HasPrefix(i.Name, "llw") {
			continue
		}
		kind := "lan"
		if i.Name == "bridge0" {
			kind = "thunderbolt"
		}
		addresses, _ := i.Addrs()
		for _, address := range addresses {
			subnet, ok := address.(*net.IPNet)
			if ok && subnet.IP.To4() != nil {
				result = append(result, localLink{i.Index, subnet.IP.To4(), subnet, kind})
			}
		}
	}
	return result
}

func socketControl(index int, broadcast bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		if err := raw.Control(func(fd uintptr) {
			optionErr = configureSocket(fd, index, broadcast)
		}); err != nil {
			return err
		}
		return optionErr
	}
}

func (link localLink) broadcast() net.IP {
	ip := make(net.IP, net.IPv4len)
	for i := range ip {
		ip[i] = link.ip[i] | ^link.subnet.Mask[i]
	}
	return ip
}

func (link localLink) udp(broadcast bool) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: socketControl(link.index, broadcast)}
	return lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort(link.ip.String(), "0"))
}

func respondDiscovery(conn net.PacketConn) error {
	var buffer [128]byte
	for {
		n, from, err := conn.ReadFrom(buffer[:])
		if err != nil {
			return err
		}
		request := strings.Split(string(buffer[:n]), " ")
		if len(request) != 2 || request[0] != "mini-connector/1" || len(request[1]) != 32 {
			continue
		}
		peer := from.(*net.UDPAddr)
		for _, link := range links() {
			if !link.subnet.Contains(peer.IP) || link.ip.Equal(peer.IP) {
				continue
			}
			reply, err := link.udp(false)
			if err == nil {
				reply.WriteTo([]byte(request[1]+" "+link.kind), peer)
				reply.Close()
			}
		}
	}
}

func discover(link localLink, kind, gatewayPort string, trace bool) []path {
	conn, err := link.udp(true)
	if err != nil {
		if trace {
			log.Printf("discover %s if=%d ip=%s: open UDP socket: %v", kind, link.index, link.ip, err)
		}
		return nil
	}
	defer conn.Close()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		if trace {
			log.Printf("discover %s: generate request token: %v", kind, err)
		}
		return nil
	}
	token := hex.EncodeToString(nonce[:])
	target := &net.UDPAddr{IP: link.broadcast(), Port: 42182}
	conn.SetDeadline(time.Now().Add(350 * time.Millisecond))
	if trace {
		log.Printf("discover %s if=%d: UDP %s -> %s", kind, link.index, conn.LocalAddr(), target)
	}
	if _, err := conn.WriteTo([]byte("mini-connector/1 "+token), target); err != nil {
		if trace {
			log.Printf("discover %s: send request: %v", kind, err)
		}
		return nil
	}
	var buffer [128]byte
	var paths []path
	seen := make(map[string]bool)
	for {
		n, from, err := conn.ReadFrom(buffer[:])
		if err != nil {
			if trace && len(paths) == 0 {
				log.Printf("discover %s if=%d: no accepted UDP reply: %v", kind, link.index, err)
			}
			return paths
		}
		peer := from.(*net.UDPAddr).IP
		peerIP := peer.String()
		replyToken, replyKind, _ := strings.Cut(string(buffer[:n]), " ")
		var reject string
		switch {
		case replyToken != token:
			reject = "request token mismatch"
		case replyKind != kind:
			reject = "link kind mismatch"
		case !link.subnet.Contains(peer):
			reject = "outside the interface subnet"
		case seen[peerIP]:
			reject = "duplicate reply"
		}
		if reject != "" {
			if trace {
				log.Printf("discover %s if=%d: ignored UDP reply from %s: %s", kind, link.index, from, reject)
			}
			continue
		}
		seen[peerIP] = true
		if trace {
			log.Printf("discover %s if=%d: accepted UDP reply from %s", kind, link.index, from)
		}
		paths = append(paths, path{kind, net.JoinHostPort(peerIP, gatewayPort), link})
		if len(paths) == 16 {
			return paths
		}
	}
}

func thunderboltAddresses() string {
	var addresses []string
	for _, link := range links() {
		if link.kind == "thunderbolt" {
			addresses = append(addresses, link.ip.String())
		}
	}
	return strings.Join(parseLinkAddresses(strings.Join(addresses, ",")), ",")
}

// A Host address advertised across another link is only dialed via a local
// Thunderbolt interface on the same subnet.
func advertisedBridgePaths(interfaces []localLink, addressList, port string) []path {
	var paths []path
	for _, address := range parseLinkAddresses(addressList) {
		ip := net.ParseIP(address).To4()
		if ip == nil {
			continue
		}
		for _, link := range interfaces {
			if link.kind == "thunderbolt" && !link.ip.Equal(ip) && link.subnet.Contains(ip) {
				paths = append(paths, path{link.kind, net.JoinHostPort(address, port), link})
			}
		}
	}
	return paths
}

func localPaths(kind, port string, trace bool) []path {
	interfaces := links()
	results := make(chan []path, len(interfaces))
	count := 0
	var paths []path
	for _, link := range interfaces {
		if link.kind != kind {
			continue
		}
		count++
		go func(link localLink) { results <- discover(link, kind, port, trace) }(link)
	}
	if trace && count == 0 {
		log.Printf("discover %s: no eligible IPv4 interface", kind)
	}
	for i := 0; i < count; i++ {
		paths = append(paths, (<-results)...)
	}
	return paths
}
