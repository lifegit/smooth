package main

import (
	"context"
	"sync"
)

type networkChanges struct {
	mu   sync.Mutex
	next chan struct{}
}

func (n *networkChanges) changed() <-chan struct{} {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.next == nil {
		n.next = make(chan struct{})
	}
	return n.next
}

func (n *networkChanges) notify() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.next != nil {
		close(n.next)
		n.next = nil
	}
}

func startNetworkChanges(ctx context.Context) *networkChanges {
	changes := &networkChanges{}
	go watchNetworkChanges(ctx, changes)
	return changes
}
