//go:build !darwin

package main

func thunderboltInterfaceName() string {
	return "bridge0"
}

func wifiInterfaceName() string {
	return ""
}

func invalidateThunderboltInterfaceCache() {}
