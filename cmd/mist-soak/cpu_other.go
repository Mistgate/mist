//go:build !windows

package main

// Process CPU is currently collected only on Windows.
func cpuMS() float64 { return -1 }
