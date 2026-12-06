//go:build !darwin || !cgo

package main

import "context"

func startBonjourAdvertiser(_ context.Context, _ string, _ int) func() {
	return func() {}
}

func startBonjourAdvertiserNamed(_ context.Context, _ string, _ int) func() {
	return func() {}
}

func startBonjourBrowser(_ context.Context, _ string, _ *discoveryCache, _ bool) (stop func(), setAWDL func(bool), ok bool) {
	return func() {}, func(bool) {}, false
}

func startBonjourBrowserNamed(_ context.Context, _ string, _ *discoveryCache, _, _ bool) (func(), bool) {
	return func() {}, false
}

func startLocalAlias(_ context.Context, _, _ string) (func(), bool) {
	return func() {}, false
}
