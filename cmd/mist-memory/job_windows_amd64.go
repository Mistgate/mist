package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Win64 layouts of JOBOBJECT_EXTENDED_LIMIT_INFORMATION (basic limits,
// IO_COUNTERS, memory limits) and PROCESS_MEMORY_COUNTERS_EX respectively.
type jobLimits struct {
	processTime, jobTime               int64
	flags                              uint32
	minWS, maxWS                       uintptr
	active                             uint32
	affinity                           uintptr
	priority, scheduling               uint32
	io                                 [6]uint64
	process, job, peakProcess, peakJob uintptr
}

type counters struct {
	size, faults                    uint32
	peakWS, ws                      uintptr
	quota                           [4]uintptr
	pagefile, peakPagefile, private uintptr
}

const (
	extendedLimits = 9
	processMemory  = 0x100
	hardCap        = 1 << 30
)

var kernel = syscall.NewLazyDLL("kernel32.dll")

// Attach just the worker to an unnamed, private job. Fail closed if the
// host disallows nested jobs. No OS, shell or VM memory settings change.
func limitWorker() (syscall.Handle, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	raw, _, err := kernel.NewProc("CreateJobObjectW").Call(0, 0)
	if raw == 0 {
		return 0, fmt.Errorf("CreateJobObjectW: %w", err)
	}
	h := syscall.Handle(raw)
	info := jobLimits{flags: processMemory, process: hardCap}
	if ok, _, err := kernel.NewProc("SetInformationJobObject").Call(raw, extendedLimits, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info)); ok == 0 {
		syscall.CloseHandle(h)
		return 0, fmt.Errorf("set process cap: %w", err)
	}
	if ok, _, err := kernel.NewProc("AssignProcessToJobObject").Call(raw, uintptr(proc)); ok == 0 {
		syscall.CloseHandle(h)
		return 0, fmt.Errorf("assign process: %w", err)
	}
	return h, nil
}

type memory struct {
	RSS, PeakRSS, Private, PeakCommit uintptr
}

func readMemory(job syscall.Handle) (memory, error) {
	var limits jobLimits
	if ok, _, err := kernel.NewProc("QueryInformationJobObject").Call(uintptr(job), extendedLimits, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits), 0); ok == 0 {
		return memory{}, fmt.Errorf("read process cap: %w", err)
	}
	if limits.flags&processMemory == 0 || limits.process != hardCap || limits.peakProcess > hardCap {
		return memory{}, fmt.Errorf("unexpected job limits: %+v", limits)
	}
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return memory{}, err
	}
	var c counters
	c.size = uint32(unsafe.Sizeof(c))
	if ok, _, err := kernel.NewProc("K32GetProcessMemoryInfo").Call(uintptr(proc), uintptr(unsafe.Pointer(&c)), uintptr(c.size)); ok == 0 {
		return memory{}, fmt.Errorf("read process counters: %w", err)
	}
	return memory{c.ws, c.peakWS, c.private, limits.peakProcess}, nil
}
