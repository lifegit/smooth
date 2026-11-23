//go:build !darwin

package main

import "context"

func watchNetworkChanges(_ context.Context, _ *networkChanges) {}
