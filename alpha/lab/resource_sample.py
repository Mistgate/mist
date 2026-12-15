"""Sample this Python process. TCP/UDP counts are endpoints attributed to this PID by the OS."""

from collections import Counter
import ctypes
from functools import cache
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time


_WINDOWS_STATES = ("UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED",
                   "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT",
                   "DELETE_TCB")
_LINUX_STATES = ("UNKNOWN", "ESTABLISHED", "SYN_SENT", "SYN_RCVD", "FIN_WAIT1", "FIN_WAIT2",
                 "TIME_WAIT", "CLOSED", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NEW_SYN_RCVD")


class _MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32), ("PageFaultCount", ctypes.c_uint32)] + [
        (name, ctypes.c_size_t) for name in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
            "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
            "PrivateUsage",
        )
    ]


class _ProcessEntry(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in ("size", "usage", "pid")] + [
        ("heap", ctypes.c_size_t), ("module", ctypes.c_uint32), ("threads", ctypes.c_uint32),
        ("parent", ctypes.c_uint32), ("priority", ctypes.c_int32), ("flags", ctypes.c_uint32),
        ("image", ctypes.c_wchar * 260),
    ]


@cache
def _windows_api():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    iphelper = ctypes.WinDLL("iphlpapi", use_last_error=True)
    handle, dword, boolean = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    signatures = [
        (kernel.GetCurrentProcess, handle, []),
        (kernel.OpenProcess, handle, [dword, boolean, dword]),
        (kernel.K32GetProcessMemoryInfo, boolean, [handle, ctypes.POINTER(_MemoryCounters), dword]),
        (kernel.GetProcessHandleCount, boolean, [handle, ctypes.POINTER(dword)]),
        (kernel.CreateToolhelp32Snapshot, handle, [dword, dword]),
        (kernel.Process32FirstW, boolean, [handle, ctypes.POINTER(_ProcessEntry)]),
        (kernel.Process32NextW, boolean, [handle, ctypes.POINTER(_ProcessEntry)]),
        (kernel.CloseHandle, boolean, [handle]),
    ]
    for fn in (iphelper.GetExtendedTcpTable, iphelper.GetExtendedUdpTable):
        signatures.append((fn, dword, [handle, ctypes.POINTER(dword), boolean, dword, dword, dword]))
    for function, result_type, argument_types in signatures:
        function.restype = result_type
        function.argtypes = argument_types
    return kernel, iphelper


def _windows_family(kernel, pid):
    handle = kernel.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = _ProcessEntry()
        entry.size = ctypes.sizeof(entry)
        found = kernel.Process32FirstW(handle, ctypes.byref(entry))
        threads = None
        children = []
        while found:
            if entry.pid == pid:
                threads = entry.threads
            elif entry.parent == pid:
                children.append({"pid": entry.pid, "image": entry.image, "os_threads": entry.threads})
            entry.size = ctypes.sizeof(entry)
            found = kernel.Process32NextW(handle, ctypes.byref(entry))
        error = ctypes.get_last_error()
        if error != 18:  # ERROR_NO_MORE_FILES
            raise ctypes.WinError(error)
        if threads is None:
            raise ProcessLookupError(pid)
        return threads, children
    finally:
        kernel.CloseHandle(handle)


def _windows_rows(function, family, table_class, layout):
    size = ctypes.c_uint32()
    buffer = None
    while True:
        result = function(buffer, ctypes.byref(size), False, family, table_class, 0)
        if result == 122:  # ERROR_INSUFFICIENT_BUFFER, including a system-wide table growing mid-read.
            buffer = ctypes.create_string_buffer(size.value)
            continue
        if result:
            raise ctypes.WinError(result)
        count = struct.unpack_from("=I", buffer)[0]
        return layout.iter_unpack(buffer.raw[4:4 + count * layout.size])


def _windows_memory(kernel, process):
    memory = _MemoryCounters()
    memory.cb = ctypes.sizeof(memory)
    handles = ctypes.c_uint32()
    if not kernel.K32GetProcessMemoryInfo(process, ctypes.byref(memory), memory.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.GetProcessHandleCount(process, ctypes.byref(handles)):
        raise ctypes.WinError(ctypes.get_last_error())

    return {
        "rss_bytes": memory.WorkingSetSize, "private_bytes": memory.PrivateUsage,
        "private_bytes_kind": "private_commit", "handles": handles.value, "handle_kind": "windows_handles",
    }


def _windows_sample(pid, include_children):
    kernel, iphelper = _windows_api()
    threads, children = _windows_family(kernel, pid)
    resources = _windows_memory(kernel, kernel.GetCurrentProcess())
    resources.update(os_threads=threads, child_processes=children)
    endpoints = {pid: Counter()}
    if include_children:
        endpoints.update((child["pid"], Counter()) for child in children)
    # Each owner-PID row ends in the owning PID. TCPv4 places state first and TCPv6 next to last.
    for family, tcp_shape, state_column, udp_shape in (
        (socket.AF_INET, "=6I", 0, "=3I"),
        (socket.AF_INET6, "=16sII16sIIII", -2, "=16sIII"),
    ):
        for row in _windows_rows(iphelper.GetExtendedTcpTable, family, 5, struct.Struct(tcp_shape)):
            if row[-1] in endpoints:
                code = row[state_column]
                endpoints[row[-1]][_WINDOWS_STATES[code] if code < len(_WINDOWS_STATES) else str(code)] += 1
        for row in _windows_rows(iphelper.GetExtendedUdpTable, family, 1, struct.Struct(udp_shape)):
            if row[-1] in endpoints:
                endpoints[row[-1]]["udp"] += 1
    if include_children:
        for child in children:
            handle = kernel.OpenProcess(0x0410, False, child["pid"])  # QUERY_INFORMATION | VM_READ
            if not handle:
                child["sample_error"] = ctypes.get_last_error()
                continue
            try:
                child.update(_windows_memory(kernel, handle))
                counts = endpoints[child["pid"]]
                udp = counts.pop("udp", 0)
                child.update(_socket_summary(counts, udp))
            except OSError as exc:
                child["sample_error"] = exc.winerror
            finally:
                kernel.CloseHandle(handle)
    counts = endpoints[pid]
    udp = counts.pop("udp", 0)
    return resources, counts, udp


def _proc_numbers(path):
    return {parts[0].rstrip(":"): int(parts[1]) for line in path.read_text().splitlines()
            if len(parts := line.split()) >= 2 and parts[1].isdigit()}


def _linux_sample(proc):
    status = _proc_numbers(proc / "status")
    smaps = _proc_numbers(proc / "smaps_rollup")
    handles = 0
    socket_inodes = set()
    for name in os.listdir(proc / "fd"):
        try:
            target = os.readlink(proc / "fd" / name)
        except FileNotFoundError:
            continue  # Includes the now-closed directory opened by listdir.
        handles += 1
        if target.startswith("socket:["):
            socket_inodes.add(target[8:-1])
    states = Counter()
    udp = 0
    for table in ("tcp", "tcp6", "udp", "udp6"):
        try:
            lines = (proc / "net" / table).read_text().splitlines()
        except FileNotFoundError:
            if table.endswith("6"):
                continue
            raise
        for line in lines[1:]:
            fields = line.split()
            if fields[9] not in socket_inodes:
                continue
            if table.startswith("tcp"):
                code = int(fields[3], 16)
                states[_LINUX_STATES[code] if code < len(_LINUX_STATES) else str(code)] += 1
            else:
                udp += 1
    return {
        "rss_bytes": status["VmRSS"] * 1024,
        "private_bytes": 1024 * sum(smaps.get(k, 0) for k in ("Private_Clean", "Private_Dirty", "Private_Hugetlb")),
        "private_bytes_kind": "private_resident", "handles": handles, "handle_kind": "file_descriptors",
        "os_threads": status["Threads"],
    }, states, udp


def _linux_family(proc):
    child_ids = set()
    for task in (proc / "task").iterdir():
        try:
            child_ids.update(int(pid) for pid in (task / "children").read_text().split())
        except FileNotFoundError:
            continue
    children = []
    for pid in sorted(child_ids):
        try:
            image = (Path("/proc") / str(pid) / "comm").read_text().strip()
        except FileNotFoundError:
            continue
        children.append({"pid": pid, "image": image})
    return children


def _socket_summary(states, udp):
    for state in ("ESTABLISHED", "LISTEN", "TIME_WAIT"):
        states.setdefault(state, 0)
    total = sum(states.values())
    return {"tcp_states": dict(states), "tcp_total": total, "tcp_live": total - states["TIME_WAIT"],
            "udp_total": udp}


def snapshot(*, include_child_resources=False):
    """Sample current values, including named workers and attributed TCP states (zero where absent).

    Kernel-owned TIME_WAIT entries with no process owner cannot be attributed to this PID.
    Child processes are listed separately. Request include_child_resources for each direct child's counters.
    Unbound sockets without table entries and Unix-domain sockets are outside the TCP/UDP counts.
    Allocation profiling can be recorded separately via tracemalloc.
    """
    pid = os.getpid()
    if os.name == "nt":
        resources, states, udp = _windows_sample(pid, include_child_resources)
    elif sys.platform.startswith("linux"):
        proc = Path("/proc/self")
        resources, states, udp = _linux_sample(proc)
        children = _linux_family(proc)
        if include_child_resources:
            for child in children:
                try:
                    data, tcp_child, udp_child = _linux_sample(Path("/proc") / str(child["pid"]))
                    child.update(data, **_socket_summary(tcp_child, udp_child))
                except OSError as exc:
                    child["sample_error"] = exc.errno
        resources["child_processes"] = children
    else:
        raise NotImplementedError("resource sampling is implemented for Windows and Linux")
    names = Counter(t.name for t in threading.enumerate())
    workers = {name: count for name, count in names.items()
               if name.startswith(("mist-", "session-exit", "hy2-")) or "process_request_thread" in name}
    return {
        "pid": pid, "monotonic_seconds": time.monotonic(), **resources,
        "python_threads": sum(names.values()), "python_thread_names": dict(names), "worker_threads": workers,
        **_socket_summary(states, udp),
    }
