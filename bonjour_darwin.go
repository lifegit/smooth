//go:build darwin && cgo

package main

/*
#include <arpa/inet.h>
#include <dns_sd.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern void goBonjourRegisterCB(DNSServiceErrorType err, char *name, uintptr_t ctx);
extern void goBonjourRecordCB(DNSServiceErrorType err, uintptr_t ctx);
extern void goBonjourBrowseCB(DNSServiceFlags flags, uint32_t ifIndex, DNSServiceErrorType err, char *name, char *regtype, char *domain, uintptr_t ctx);
extern void goBonjourResolveCB(DNSServiceFlags flags, uint32_t ifIndex, DNSServiceErrorType err, char *hosttarget, uint16_t port, uintptr_t ctx);
extern void goBonjourAddrInfoCB(DNSServiceFlags flags, uint32_t ifIndex, DNSServiceErrorType err, int family, void *ipBytes, uintptr_t ctx);

static void smoothRegisterCB(
    DNSServiceRef sdRef, DNSServiceFlags flags, DNSServiceErrorType errorCode,
    const char *name, const char *regtype, const char *domain, void *context
) {
    (void)sdRef; (void)flags; (void)regtype; (void)domain;
    goBonjourRegisterCB(errorCode, (char *)name, (uintptr_t)context);
}

static void smoothRecordCB(
    DNSServiceRef sdRef, DNSRecordRef recordRef, DNSServiceFlags flags,
    DNSServiceErrorType errorCode, void *context
) {
    (void)sdRef; (void)recordRef; (void)flags;
    goBonjourRecordCB(errorCode, (uintptr_t)context);
}

static void smoothBrowseCB(
    DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
    DNSServiceErrorType errorCode, const char *serviceName,
    const char *regtype, const char *replyDomain, void *context
) {
    (void)sdRef;
    goBonjourBrowseCB(flags, interfaceIndex, errorCode, (char *)serviceName, (char *)regtype, (char *)replyDomain, (uintptr_t)context);
}

static void smoothResolveCB(
    DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
    DNSServiceErrorType errorCode, const char *fullname, const char *hosttarget,
    uint16_t port, uint16_t txtLen, const unsigned char *txtRecord, void *context
) {
    (void)sdRef; (void)fullname; (void)txtLen; (void)txtRecord;
    goBonjourResolveCB(flags, interfaceIndex, errorCode, (char *)hosttarget, ntohs(port), (uintptr_t)context);
}

static void smoothAddrInfoCB(
    DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
    DNSServiceErrorType errorCode, const char *hostname,
    const struct sockaddr *address, uint32_t ttl, void *context
) {
    (void)sdRef; (void)hostname; (void)ttl;
    if (errorCode != kDNSServiceErr_NoError || address == NULL) {
        return;
    }
    if (address->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)address;
        goBonjourAddrInfoCB(flags, interfaceIndex, errorCode, AF_INET, (void *)&sin->sin_addr, (uintptr_t)context);
    } else if (address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)address;
        goBonjourAddrInfoCB(flags, interfaceIndex, errorCode, AF_INET6, (void *)&sin6->sin6_addr, (uintptr_t)context);
    }
}

static DNSServiceErrorType smoothRegister(
    DNSServiceRef *sdRef, DNSServiceFlags flags, const char *name,
    const char *regtype, uint16_t port, uintptr_t ctx
) {
    return DNSServiceRegister(
        sdRef, flags, kDNSServiceInterfaceIndexAny, name, regtype,
        NULL, NULL, htons(port), 0, NULL, smoothRegisterCB, (void *)ctx
    );
}

static DNSServiceErrorType smoothRegisterLocalA(
    DNSServiceRef *sdRef, const char *fullname,
    const void *ipv4Bytes, uint32_t ttl, uintptr_t ctx
) {
    DNSServiceErrorType err = DNSServiceCreateConnection(sdRef);
    if (err != kDNSServiceErr_NoError) {
        return err;
    }
    DNSRecordRef recRef = NULL;
    err = DNSServiceRegisterRecord(
        *sdRef, &recRef,
        kDNSServiceFlagsShared,
        kDNSServiceInterfaceIndexLocalOnly,
        fullname,
        kDNSServiceType_A,
        kDNSServiceClass_IN,
        4,
        ipv4Bytes,
        ttl,
        smoothRecordCB,
        (void *)ctx
    );
    if (err != kDNSServiceErr_NoError) {
        DNSServiceRefDeallocate(*sdRef);
        *sdRef = NULL;
        return err;
    }
    // Also register an IPv4-mapped IPv6 AAAA record (::ffff:a.b.c.d) on LocalOnly
    // so dual-stack resolvers (curl/browsers) do not wait 5s for an mDNS AAAA timeout
    // when the peer is not on the current LAN.
    uint8_t mapped6[16];
    memset(mapped6, 0, sizeof(mapped6));
    mapped6[10] = 0xff;
    mapped6[11] = 0xff;
    memcpy(mapped6 + 12, ipv4Bytes, 4);
    DNSRecordRef recRef6 = NULL;
    (void)DNSServiceRegisterRecord(
        *sdRef, &recRef6,
        kDNSServiceFlagsShared,
        kDNSServiceInterfaceIndexLocalOnly,
        fullname,
        kDNSServiceType_AAAA,
        kDNSServiceClass_IN,
        16,
        mapped6,
        ttl,
        smoothRecordCB,
        (void *)ctx
    );
    return kDNSServiceErr_NoError;
}

static DNSServiceErrorType smoothBrowse(
    DNSServiceRef *sdRef, DNSServiceFlags flags, const char *regtype, uintptr_t ctx
) {
    return DNSServiceBrowse(
        sdRef, flags, kDNSServiceInterfaceIndexAny, regtype, NULL,
        smoothBrowseCB, (void *)ctx
    );
}

static DNSServiceErrorType smoothResolve(
    DNSServiceRef *sdRef, DNSServiceFlags flags, uint32_t ifIndex,
    const char *name, const char *regtype, const char *domain, uintptr_t ctx
) {
    return DNSServiceResolve(
        sdRef, flags, ifIndex, name, regtype, domain,
        smoothResolveCB, (void *)ctx
    );
}

static DNSServiceErrorType smoothGetAddrInfo(
    DNSServiceRef *sdRef, DNSServiceFlags flags, uint32_t ifIndex,
    const char *hostname, uintptr_t ctx
) {
    return DNSServiceGetAddrInfo(
        sdRef, flags, ifIndex, kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6,
        hostname, smoothAddrInfoCB, (void *)ctx
    );
}

// Wait for either the DNS-SD fd or the stop-pipe read fd to become readable.
// Returns: 1 = dnssd ready, 0 = stopped, -1 = error.
static int smoothPollTwo(int dnssdFD, int wakeFD) {
    struct pollfd fds[2];
    fds[0].fd = dnssdFD;
    fds[0].events = POLLIN;
    fds[0].revents = 0;
    fds[1].fd = wakeFD;
    fds[1].events = POLLIN;
    fds[1].revents = 0;
    int rc = poll(fds, 2, -1);
    if (rc < 0) {
        return -1;
    }
    if (fds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
        return 0;
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
        return 1;
    }
    return 0;
}
*/
import "C"

import (
	"context"
	"log"
	"net"
	"net/netip"
	"runtime/cgo"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

type dnssdOp struct {
	ref     C.DNSServiceRef
	handle  cgo.Handle
	wakeR   int
	wakeW   int
	once    sync.Once
	done    chan struct{}
}

func startDNSSDOp(ref C.DNSServiceRef, handle cgo.Handle) *dnssdOp {
	var pipeFDs [2]int
	if err := syscall.Pipe(pipeFDs[:]); err != nil {
		C.DNSServiceRefDeallocate(ref)
		handle.Delete()
		return nil
	}
	syscall.CloseOnExec(pipeFDs[0])
	syscall.CloseOnExec(pipeFDs[1])
	op := &dnssdOp{
		ref:    ref,
		handle: handle,
		wakeR:  pipeFDs[0],
		wakeW:  pipeFDs[1],
		done:   make(chan struct{}),
	}
	go op.loop()
	return op
}

func (o *dnssdOp) loop() {
	defer close(o.done)
	defer func() {
		C.DNSServiceRefDeallocate(o.ref)
		o.handle.Delete()
		syscall.Close(o.wakeR)
	}()
	fd := C.DNSServiceRefSockFD(o.ref)
	if fd < 0 {
		return
	}
	for {
		rc := C.smoothPollTwo(fd, C.int(o.wakeR))
		if rc != 1 {
			return
		}
		if errCode := C.DNSServiceProcessResult(o.ref); errCode != C.kDNSServiceErr_NoError {
			return
		}
	}
}

func (o *dnssdOp) stopAsync() {
	if o == nil {
		return
	}
	o.once.Do(func() {
		syscall.Close(o.wakeW)
	})
}

func (o *dnssdOp) stopWait() {
	if o == nil {
		return
	}
	o.stopAsync()
	<-o.done
}

// --- Host advertiser ---

type bonjourRegisterState struct {
	name string
}

//export goBonjourRegisterCB
func goBonjourRegisterCB(errCode C.DNSServiceErrorType, name *C.char, ctx C.uintptr_t) {
	if errCode != C.kDNSServiceErr_NoError {
		log.Printf("bonjour: register failed (error %d)", int(errCode))
		return
	}
	if name != nil {
		log.Printf("bonjour: advertising %s (%s)", C.GoString(name), bonjourServiceType)
	}
}

type bonjourLocalAliasState struct {
	hostname string
	ip       string
}

//export goBonjourRecordCB
func goBonjourRecordCB(errCode C.DNSServiceErrorType, ctx C.uintptr_t) {
	state := cgo.Handle(ctx).Value().(*bonjourLocalAliasState)
	if errCode != C.kDNSServiceErr_NoError {
		log.Printf("bonjour: local alias %s -> %s failed (error %d)", state.hostname, state.ip, int(errCode))
		return
	}
	log.Printf("bonjour: local alias active %s -> %s (LocalOnly)", state.hostname, state.ip)
}

func startLocalAlias(ctx context.Context, hostname, ipStr string) (func(), bool) {
	hostname = normalizeLocalAlias(hostname)
	ip := net.ParseIP(ipStr).To4()
	if hostname == "" || ip == nil {
		return func() {}, false
	}
	cHost := C.CString(hostname)
	defer C.free(unsafe.Pointer(cHost))

	state := &bonjourLocalAliasState{hostname: hostname, ip: ip.String()}
	h := cgo.NewHandle(state)
	var ref C.DNSServiceRef
	if errCode := C.smoothRegisterLocalA(&ref, cHost, unsafe.Pointer(&ip[0]), 60, C.uintptr_t(h)); errCode != C.kDNSServiceErr_NoError {
		h.Delete()
		log.Printf("bonjour: could not register local alias %s -> %s (error %d)", hostname, ip.String(), int(errCode))
		return func() {}, false
	}
	op := startDNSSDOp(ref, h)
	if op == nil {
		return func() {}, false
	}
	stopCtx := context.AfterFunc(ctx, op.stopAsync)
	return func() {
		stopCtx()
		op.stopWait()
	}, true
}

func startBonjourAdvertiser(ctx context.Context, fingerprint string, port int) func() {
	if fingerprint == "" {
		return func() {}
	}
	return startBonjourAdvertiserNamed(ctx, bonjourInstanceName(fingerprint), port)
}

func startBonjourAdvertiserNamed(ctx context.Context, instance string, port int) func() {
	if instance == "" || port <= 0 || port > 65535 {
		return func() {}
	}
	cName := C.CString(instance)
	defer C.free(unsafe.Pointer(cName))
	cType := C.CString(bonjourServiceType)
	defer C.free(unsafe.Pointer(cType))

	state := &bonjourRegisterState{name: instance}
	h := cgo.NewHandle(state)
	var ref C.DNSServiceRef
	flags := C.DNSServiceFlags(C.kDNSServiceFlagsIncludeP2P)
	if errCode := C.smoothRegister(&ref, flags, cName, cType, C.uint16_t(port), C.uintptr_t(h)); errCode != C.kDNSServiceErr_NoError {
		h.Delete()
		log.Printf("bonjour: could not advertise %s (error %d)", instance, int(errCode))
		return func() {}
	}
	op := startDNSSDOp(ref, h)
	if op == nil {
		return func() {}
	}
	stopCtx := context.AfterFunc(ctx, op.stopAsync)
	return func() {
		stopCtx()
		op.stopWait()
	}
}

func startBonjourBrowserNamed(ctx context.Context, instance string, cache *discoveryCache, includeP2P, trace bool) (func(), bool) {
	b := &bonjourBrowser{
		targetName: instance,
		cache:      cache,
		trace:      trace,
		resolves:   make(map[browseKey]*dnssdOp),
		addrOps:    make(map[browseKey]*dnssdOp),
		hosts:      make(map[browseKey]string),
		ports:      make(map[browseKey]uint16),
	}
	baseOp := b.startBrowseOp(false)
	if baseOp == nil {
		return func() {}, false
	}
	b.mu.Lock()
	b.baseOp = baseOp
	b.mu.Unlock()
	if includeP2P {
		b.setAWDLEnabled(true)
	}
	stopCtx := context.AfterFunc(ctx, b.stop)
	return func() {
		stopCtx()
		b.stop()
	}, true
}

// --- Client browser ---

type browseKey struct {
	ifIndex uint32
	p2p     bool
}

type bonjourBrowser struct {
	targetName string
	cache      *discoveryCache
	trace      bool

	mu        sync.Mutex
	closed    bool
	baseOp    *dnssdOp
	p2pOp     *dnssdOp
	resolves  map[browseKey]*dnssdOp
	addrOps   map[browseKey]*dnssdOp
	hosts     map[browseKey]string
	ports     map[browseKey]uint16
}

type browseCBContext struct {
	browser *bonjourBrowser
	p2p     bool
}

type resolveCBContext struct {
	browser *bonjourBrowser
	key     browseKey
}

type addrCBContext struct {
	browser *bonjourBrowser
	key     browseKey
	port    uint16
}

func startBonjourBrowser(ctx context.Context, fingerprint string, cache *discoveryCache, trace bool) (func(), func(bool), bool) {
	b := &bonjourBrowser{
		targetName: bonjourInstanceName(fingerprint),
		cache:      cache,
		trace:      trace,
		resolves:   make(map[browseKey]*dnssdOp),
		addrOps:    make(map[browseKey]*dnssdOp),
		hosts:      make(map[browseKey]string),
		ports:      make(map[browseKey]uint16),
	}
	baseOp := b.startBrowseOp(false)
	if baseOp == nil {
		return func() {}, func(bool) {}, false
	}
	b.mu.Lock()
	b.baseOp = baseOp
	b.mu.Unlock()

	stopCtx := context.AfterFunc(ctx, b.stop)
	stop := func() {
		stopCtx()
		b.stop()
	}
	return stop, b.setAWDLEnabled, true
}

func (b *bonjourBrowser) startBrowseOp(p2p bool) *dnssdOp {
	cType := C.CString(bonjourServiceType)
	defer C.free(unsafe.Pointer(cType))
	var flags C.DNSServiceFlags
	if p2p {
		flags = C.kDNSServiceFlagsIncludeP2P
	}
	h := cgo.NewHandle(&browseCBContext{browser: b, p2p: p2p})
	var ref C.DNSServiceRef
	if errCode := C.smoothBrowse(&ref, flags, cType, C.uintptr_t(h)); errCode != C.kDNSServiceErr_NoError {
		h.Delete()
		if b.trace {
			log.Printf("bonjour: browse (p2p=%v) failed (error %d)", p2p, int(errCode))
		}
		return nil
	}
	return startDNSSDOp(ref, h)
}

func (b *bonjourBrowser) setAWDLEnabled(enabled bool) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	if enabled {
		if b.p2pOp != nil {
			b.mu.Unlock()
			return
		}
		b.mu.Unlock()
		op := b.startBrowseOp(true)
		if op == nil {
			return
		}
		b.mu.Lock()
		if b.closed || b.p2pOp != nil {
			b.mu.Unlock()
			op.stopAsync()
			return
		}
		b.p2pOp = op
		b.mu.Unlock()
		if b.trace {
			log.Print("bonjour: enabled AWDL P2P browse")
		}
		return
	}

	// Disable P2P browse and tear down any P2P-only resolve/addr queries.
	p2pOp := b.p2pOp
	b.p2pOp = nil
	var toStop []*dnssdOp
	if p2pOp != nil {
		toStop = append(toStop, p2pOp)
	}
	var removedIfs []int
	for k, op := range b.resolves {
		if k.p2p {
			toStop = append(toStop, op)
			delete(b.resolves, k)
			delete(b.hosts, k)
			delete(b.ports, k)
			removedIfs = append(removedIfs, int(k.ifIndex))
		}
	}
	for k, op := range b.addrOps {
		if k.p2p {
			toStop = append(toStop, op)
			delete(b.addrOps, k)
		}
	}
	b.mu.Unlock()

	for _, op := range toStop {
		op.stopAsync()
	}
	for _, ifIdx := range removedIfs {
		if iface, err := net.InterfaceByIndex(ifIdx); err == nil && strings.HasPrefix(iface.Name, "awdl") {
			b.cache.removeInterface(ifIdx)
		}
	}
	if b.trace && p2pOp != nil {
		log.Print("bonjour: disabled AWDL P2P browse")
	}
}

func (b *bonjourBrowser) stop() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	var ops []*dnssdOp
	if b.baseOp != nil {
		ops = append(ops, b.baseOp)
		b.baseOp = nil
	}
	if b.p2pOp != nil {
		ops = append(ops, b.p2pOp)
		b.p2pOp = nil
	}
	for k, op := range b.resolves {
		ops = append(ops, op)
		delete(b.resolves, k)
	}
	for k, op := range b.addrOps {
		ops = append(ops, op)
		delete(b.addrOps, k)
	}
	b.mu.Unlock()

	for _, op := range ops {
		op.stopAsync()
	}
}

//export goBonjourBrowseCB
func goBonjourBrowseCB(
	flags C.DNSServiceFlags, ifIndex C.uint32_t, errCode C.DNSServiceErrorType,
	name *C.char, regtype *C.char, domain *C.char, ctx C.uintptr_t,
) {
	if errCode != C.kDNSServiceErr_NoError || name == nil {
		return
	}
	cbCtx := cgo.Handle(ctx).Value().(*browseCBContext)
	b := cbCtx.browser
	serviceName := C.GoString(name)
	if !strings.EqualFold(serviceName, b.targetName) {
		return
	}
	idx := uint32(ifIndex)
	iface, err := net.InterfaceByIndex(int(idx))
	if err != nil {
		return
	}
	kind := classifyInterface(iface.Name)
	if kind == "" {
		return
	}
	// On the P2P browse stream, only process AWDL interfaces so we don't duplicate
	// regular thunderbolt/lan resolves already handled by baseOp.
	if cbCtx.p2p && kind != "awdl" {
		return
	}
	if !cbCtx.p2p && kind == "awdl" {
		return
	}

	key := browseKey{ifIndex: idx, p2p: cbCtx.p2p}
	if flags&C.kDNSServiceFlagsAdd != 0 {
		b.handleServiceAdded(key, serviceName, C.GoString(regtype), C.GoString(domain), iface.Name, kind)
	} else {
		b.handleServiceRemoved(key, iface.Name, kind)
	}
}

func (b *bonjourBrowser) handleServiceAdded(key browseKey, name, regtype, domain, ifName, kind string) {
	b.mu.Lock()
	if b.closed || b.resolves[key] != nil {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()

	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	cType := C.CString(regtype)
	defer C.free(unsafe.Pointer(cType))
	cDomain := C.CString(domain)
	defer C.free(unsafe.Pointer(cDomain))

	var flags C.DNSServiceFlags
	if key.p2p {
		flags = C.kDNSServiceFlagsIncludeP2P
	}
	h := cgo.NewHandle(&resolveCBContext{browser: b, key: key})
	var ref C.DNSServiceRef
	if errCode := C.smoothResolve(&ref, flags, C.uint32_t(key.ifIndex), cName, cType, cDomain, C.uintptr_t(h)); errCode != C.kDNSServiceErr_NoError {
		h.Delete()
		return
	}
	op := startDNSSDOp(ref, h)
	if op == nil {
		return
	}
	b.mu.Lock()
	if b.closed || b.resolves[key] != nil {
		b.mu.Unlock()
		op.stopAsync()
		return
	}
	b.resolves[key] = op
	b.mu.Unlock()
	if b.trace {
		log.Printf("bonjour: found %s on %s (%s, if=%d)", name, ifName, kind, key.ifIndex)
	}
}

func (b *bonjourBrowser) handleServiceRemoved(key browseKey, ifName, kind string) {
	b.mu.Lock()
	resOp := b.resolves[key]
	delete(b.resolves, key)
	addrOp := b.addrOps[key]
	delete(b.addrOps, key)
	delete(b.hosts, key)
	delete(b.ports, key)
	b.mu.Unlock()

	if resOp != nil {
		resOp.stopAsync()
	}
	if addrOp != nil {
		addrOp.stopAsync()
	}
	b.cache.removeInterface(int(key.ifIndex))
	if b.trace {
		log.Printf("bonjour: lost service on %s (%s, if=%d)", ifName, kind, key.ifIndex)
	}
}

//export goBonjourResolveCB
func goBonjourResolveCB(
	cbFlags C.DNSServiceFlags, ifIndex C.uint32_t, errCode C.DNSServiceErrorType,
	hosttarget *C.char, port C.uint16_t, ctx C.uintptr_t,
) {
	_, _ = cbFlags, ifIndex
	if errCode != C.kDNSServiceErr_NoError || hosttarget == nil {
		return
	}
	cbCtx := cgo.Handle(ctx).Value().(*resolveCBContext)
	b := cbCtx.browser
	host := strings.TrimSuffix(C.GoString(hosttarget), ".")
	p := uint16(port)
	b.cache.setPeerHost(host)

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	if b.hosts[cbCtx.key] == host && b.ports[cbCtx.key] == p && b.addrOps[cbCtx.key] != nil {
		b.mu.Unlock()
		return
	}
	oldAddrOp := b.addrOps[cbCtx.key]
	b.hosts[cbCtx.key] = host
	b.ports[cbCtx.key] = p
	b.mu.Unlock()

	if oldAddrOp != nil {
		oldAddrOp.stopAsync()
	}

	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))
	var flags C.DNSServiceFlags
	if cbCtx.key.p2p {
		flags = C.kDNSServiceFlagsIncludeP2P
	}
	h := cgo.NewHandle(&addrCBContext{browser: b, key: cbCtx.key, port: p})
	var ref C.DNSServiceRef
	if errCode := C.smoothGetAddrInfo(&ref, flags, C.uint32_t(cbCtx.key.ifIndex), cHost, C.uintptr_t(h)); errCode != C.kDNSServiceErr_NoError {
		h.Delete()
		return
	}
	op := startDNSSDOp(ref, h)
	if op == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		op.stopAsync()
		return
	}
	prev := b.addrOps[cbCtx.key]
	b.addrOps[cbCtx.key] = op
	b.mu.Unlock()
	if prev != nil && prev != oldAddrOp {
		prev.stopAsync()
	}
}

//export goBonjourAddrInfoCB
func goBonjourAddrInfoCB(
	flags C.DNSServiceFlags, ifIndex C.uint32_t, errCode C.DNSServiceErrorType,
	family C.int, ipBytes unsafe.Pointer, ctx C.uintptr_t,
) {
	if errCode != C.kDNSServiceErr_NoError || ipBytes == nil {
		return
	}
	cbCtx := cgo.Handle(ctx).Value().(*addrCBContext)
	b := cbCtx.browser
	idx := int(ifIndex)
	if idx == 0 {
		idx = int(cbCtx.key.ifIndex)
	}
	iface, err := net.InterfaceByIndex(idx)
	if err != nil {
		return
	}
	kind := classifyInterface(iface.Name)
	if kind == "" {
		return
	}

	var addr netip.Addr
	switch int(family) {
	case syscall.AF_INET:
		var raw [4]byte
		copy(raw[:], unsafe.Slice((*byte)(ipBytes), 4))
		addr = netip.AddrFrom4(raw)
	case syscall.AF_INET6:
		var raw [16]byte
		copy(raw[:], unsafe.Slice((*byte)(ipBytes), 16))
		addr = netip.AddrFrom16(raw)
		if addr.IsLinkLocalUnicast() {
			addr = addr.WithZone(iface.Name)
		}
	default:
		return
	}
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return
	}

	if flags&C.kDNSServiceFlagsAdd != 0 {
		b.cache.upsert(discoveredEndpoint{
			kind:    kind,
			ifIndex: idx,
			ifName:  iface.Name,
			addr:    addr,
			port:    cbCtx.port,
		})
		if b.trace {
			log.Printf("bonjour: resolved %s on %s -> %s:%d", kind, iface.Name, addr, cbCtx.port)
		}
	} else {
		b.cache.remove(idx, addr, cbCtx.port)
		if b.trace {
			log.Printf("bonjour: removed %s on %s -> %s:%d", kind, iface.Name, addr, cbCtx.port)
		}
	}
}
