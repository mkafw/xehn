//go:build !windows

package main

import "strconv"

// Cross-platform no-op stubs for Windows-only system integration, so the
// CLI / WARP endpoint scanner can build and run on Linux/macOS.

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

func dnsGuardPath() string                  { return "" }
func guardHostDNS(_ string)                 {}
func restoreHostDNS()                       {}
func dnsGuardSummary() string               { return "unsupported on this platform" }

func tr(s string) string { return s }

func shortVersion() string {
	if v := resolveVersion(); v != "dev" {
		return "v" + v
	}
	return "dev"
}
