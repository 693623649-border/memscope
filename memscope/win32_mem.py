"""Win32 原生内存与进程底层采集、安全瘦身及 WSL 内部透视模块（零第三方依赖）."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import subprocess
import threading
import time
from typing import Any

# Win32 常量
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001
SYSTEM_PROCESS_INFORMATION_CLASS = 5
SYSTEM_MEMORY_LIST_INFORMATION_CLASS = 80
MEMORY_EMPTY_WORKING_SETS = 2
MEMORY_FLUSH_MODIFIED_LIST = 3
MEMORY_PURGE_STANDBY_LIST = 4
SE_PRIVILEGE_ENABLED = 0x00000002
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
CREATE_NO_WINDOW = 0x08000000

# 禁止误杀及禁止自动工作集裁剪的系统、训练与核心开发守护进程（小写）
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset({
    "system",
    "system idle",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "svchost.exe",
    "explorer.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "vmmemwsl",
    "vmmem",
    "wslservice.exe",
    "wslhost.exe",
    "wsl.exe",
    "docker.exe",
    "docker-compose.exe",
    "dockerd.exe",
    "com.docker.backend.exe",
    "ssh.exe",
    "sshd.exe",
    "python.exe",
    "pythonw.exe",
    "uv.exe",
    "node.exe",
    "bun.exe",
    "bash.exe",
    "pwsh.exe",
    "powershell.exe",
    "conhost.exe",
    "openconsole.exe",
    "windowsterminal.exe",
    "wt.exe",
    "lody.exe",
    "magpie.exe",
    "agy.exe",
    "codex.exe",
    "claude.exe",
})

# 训练期专用正向白名单：仅允许对纯桌面浏览器/聊天/搜索/输入法进程做温和无损瘦身，绝不碰任何训练/容器/开发进程
DESKTOP_ONLY_TRIM_ALLOWLIST: frozenset[str] = frozenset({
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "cefviewwing.exe",
    "wechat.exe",
    "weixin.exe",
    "wechatappex.exe",
    "qq.exe",
    "feishu.exe",
    "lark.exe",
    "dingtalk.exe",
    "discord.exe",
    "slack.exe",
    "telegram.exe",
    "steamwebhelper.exe",
    "spotify.exe",
    "cloudmusic.exe",
    "qqmusic.exe",
    "searchhost.exe",
    "searchindexer.exe",
    "widgets.exe",
    "textinputhost.exe",
    "doubaoimeassist.exe",
    "imeservice.exe",
    "phoneexperiencehost.exe",
})

_TRAINING_CMD_MARKERS: tuple[str, ...] = (
    "rl_stage",
    "rl-v8",
    "rl-v7",
    "rl-v9",
    "hold_v8",
    "g4_grab_and_hold",
    "rl_v84",
    "rl_v83",
    "rl_kiri_guard",
    "run_funnel",
    "screen.py",
    "sglang",
    "vllm",
    "verl",
    "train_lora",
    "launch_resume",
    "recover_step",
)


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", wintypes.DWORD),
        ("ProcessCount", wintypes.DWORD),
        ("ThreadCount", wintypes.DWORD),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wintypes.ULONG),
        ("NumberOfThreads", wintypes.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_int64),
        ("HardFaultCount", wintypes.ULONG),
        ("NumberOfThreadsHighWatermark", wintypes.ULONG),
        ("CycleTime", ctypes.c_uint64),
        ("CreateTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("KernelTime", ctypes.c_int64),
        ("ImageName", UNICODE_STRING),
        ("BasePriority", wintypes.LONG),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wintypes.ULONG),
        ("SessionId", wintypes.ULONG),
        ("UniqueProcessKey", ctypes.c_size_t),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wintypes.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
    ]


class SYSTEM_MEMORY_LIST_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ZeroPageCount", ctypes.c_size_t),
        ("FreePageCount", ctypes.c_size_t),
        ("ModifiedPageCount", ctypes.c_size_t),
        ("ModifiedNoWritePageCount", ctypes.c_size_t),
        ("BadPageCount", ctypes.c_size_t),
        ("PageCountByPriority", ctypes.c_size_t * 8),
        ("RepurposedPagesByPriority", ctypes.c_size_t * 8),
        ("ModifiedPageCountPageFile", ctypes.c_size_t),
    ]


class LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", wintypes.DWORD),
        ("HighPart", wintypes.LONG),
    ]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Luid", LUID),
        ("Attributes", wintypes.DWORD),
    ]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", wintypes.DWORD),
        ("Privileges", LUID_AND_ATTRIBUTES * 1),
    ]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_user32.GetForegroundWindow.restype = wintypes.HWND
_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_user32.GetWindowThreadProcessId.restype = wintypes.DWORD

_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
_kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
_kernel32.TerminateProcess.restype = wintypes.BOOL
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
_kernel32.ReleaseMutex.restype = wintypes.BOOL
ERROR_ALREADY_EXISTS = 183


def acquire_single_instance_mutex(name: str) -> tuple[bool, Any]:
    """创建 Win32 命名互斥量，严禁同一端口同时启动两个 MemScope 实例造成双倍清理撞车."""
    handle = _kernel32.CreateMutexW(None, True, name)
    if not handle:
        return False, None
    err = ctypes.get_last_error()
    if err == ERROR_ALREADY_EXISTS:
        _kernel32.CloseHandle(handle)
        return False, None
    return True, handle


def release_single_instance_mutex(handle: Any) -> None:
    if handle:
        try:
            _kernel32.ReleaseMutex(handle)
        except Exception:
            pass
        try:
            _kernel32.CloseHandle(handle)
        except Exception:
            pass
_psapi.EmptyWorkingSet.argtypes = [wintypes.HANDLE]
_psapi.EmptyWorkingSet.restype = wintypes.BOOL
_ntdll.NtQuerySystemInformation.argtypes = [
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
]
_ntdll.NtQuerySystemInformation.restype = ctypes.c_long
_ntdll.NtSetSystemInformation.argtypes = [
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
]
_ntdll.NtSetSystemInformation.restype = ctypes.c_long


def is_admin() -> bool:
    try:
        return bool(_shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_foreground_pid() -> int:
    """获取当前用户正在交互的前台窗口所属 PID，用于工作集裁剪时保护前台流畅度."""
    try:
        hwnd = _user32.GetForegroundWindow()
        if not hwnd:
            return 0
        pid = wintypes.DWORD(0)
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return int(pid.value)
    except Exception:
        return 0


def _enable_privilege(privilege_name: str) -> bool:
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(
        _kernel32.GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        ctypes.byref(token),
    ):
        return False
    try:
        luid = LUID()
        if not _advapi32.LookupPrivilegeValueW(None, privilege_name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        ok = _advapi32.AdjustTokenPrivileges(
            token, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None
        )
        last_err = ctypes.get_last_error()
        return bool(ok) and last_err == 0
    finally:
        _kernel32.CloseHandle(token)


class Win32MemoryCollector:
    """线程安全的 Win32 核心内存采集器（含进程路径缓存与异步 WSL 探针）."""

    def __init__(self) -> None:
        self._path_cache: dict[tuple[int, int], str] = {}
        self._path_lock = threading.Lock()
        self._wsl_lock = threading.Lock()
        self._wsl_cache: dict[str, Any] = {
            "available": False,
            "updated_at": 0.0,
            "mem_total_bytes": 0,
            "mem_available_bytes": 0,
            "mem_used_bytes": 0,
            "buffers_bytes": 0,
            "cached_bytes": 0,
            "anon_pages_bytes": 0,
            "swap_used_bytes": 0,
            "top_processes": [],
            "error": "",
        }
        self._wsl_probing = False
        self._own_pid = os.getpid()

    def _query_exe_path(self, pid: int, create_time: int) -> str:
        if pid <= 4:
            return ""
        key = (pid, create_time)
        with self._path_lock:
            cached = self._path_cache.get(key)
        if cached is not None:
            return cached

        path = ""
        handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            try:
                buf_len = wintypes.DWORD(512)
                buf = ctypes.create_unicode_buffer(buf_len.value)
                if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                    path = buf.value
            finally:
                _kernel32.CloseHandle(handle)

        with self._path_lock:
            if len(self._path_cache) > 4096:
                self._path_cache.clear()
            self._path_cache[key] = path
        return path

    def collect_system_memory(self) -> dict[str, Any]:
        ms = MEMORYSTATUSEX()
        ms.dwLength = ctypes.sizeof(ms)
        if not _kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            raise OSError(f"GlobalMemoryStatusEx failed: {ctypes.get_last_error()}")

        pi = PERFORMANCE_INFORMATION()
        pi.cb = ctypes.sizeof(pi)
        if not _psapi.GetPerformanceInfo(ctypes.byref(pi), pi.cb):
            raise OSError(f"GetPerformanceInfo failed: {ctypes.get_last_error()}")

        page_size = int(pi.PageSize) or 4096
        total_phys = int(ms.ullTotalPhys)
        avail_phys = int(ms.ullAvailPhys)
        used_phys = max(0, total_phys - avail_phys)

        commit_total = int(pi.CommitTotal) * page_size
        commit_limit = int(pi.CommitLimit) * page_size
        commit_peak = int(pi.CommitPeak) * page_size
        kernel_total = int(pi.KernelTotal) * page_size
        kernel_paged = int(pi.KernelPaged) * page_size
        kernel_nonpaged = int(pi.KernelNonpaged) * page_size
        system_cache = int(pi.SystemCache) * page_size

        # 底层物理页表（Standby / Modified / Zero / Free）
        zero_bytes = 0
        free_bytes = 0
        standby_bytes = 0
        modified_bytes = 0
        modified_nowrite_bytes = 0
        mem_list_ok = False
        try:
            ml = SYSTEM_MEMORY_LIST_INFORMATION()
            ret_len = wintypes.ULONG(0)
            st = _ntdll.NtQuerySystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                ctypes.byref(ml),
                ctypes.sizeof(ml),
                ctypes.byref(ret_len),
            )
            if st == 0:
                mem_list_ok = True
                zero_bytes = int(ml.ZeroPageCount) * page_size
                free_bytes = int(ml.FreePageCount) * page_size
                standby_bytes = sum(int(x) for x in ml.PageCountByPriority) * page_size
                modified_bytes = int(ml.ModifiedPageCount) * page_size
                modified_nowrite_bytes = int(ml.ModifiedNoWritePageCount) * page_size
        except Exception:
            mem_list_ok = False

        return {
            "timestamp": time.time(),
            "is_admin": is_admin(),
            "page_size": page_size,
            "total_phys_bytes": total_phys,
            "avail_phys_bytes": avail_phys,
            "used_phys_bytes": used_phys,
            "memory_load_pct": round((used_phys / total_phys) * 100.0, 2) if total_phys else 0.0,
            "commit_total_bytes": commit_total,
            "commit_limit_bytes": commit_limit,
            "commit_peak_bytes": commit_peak,
            "commit_pct": round((commit_total / commit_limit) * 100.0, 2) if commit_limit else 0.0,
            "kernel_total_bytes": kernel_total,
            "kernel_paged_bytes": kernel_paged,
            "kernel_nonpaged_bytes": kernel_nonpaged,
            "system_cache_bytes": system_cache,
            "mem_list_available": mem_list_ok,
            "zero_bytes": zero_bytes,
            "free_bytes": free_bytes,
            "standby_bytes": standby_bytes,
            "modified_bytes": modified_bytes + modified_nowrite_bytes,
            "process_count": int(pi.ProcessCount),
            "thread_count": int(pi.ThreadCount),
            "handle_count": int(pi.HandleCount),
        }

    def collect_processes(self) -> list[dict[str, Any]]:
        buf_size = 2 * 1024 * 1024
        buf = None
        for _ in range(8):
            buf = ctypes.create_string_buffer(buf_size)
            ret_len = wintypes.ULONG(0)
            status = _ntdll.NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf,
                buf_size,
                ctypes.byref(ret_len),
            )
            if status == 0:
                break
            if (status & 0xFFFFFFFF) == 0xC0000004:
                buf_size = max(buf_size * 2, int(ret_len.value) + 131072)
            else:
                raise OSError(f"NtQuerySystemInformation(5) failed: {hex(status & 0xFFFFFFFF)}")
        else:
            raise OSError("NtQuerySystemInformation(5) exceeded buffer retries")

        assert buf is not None
        base_addr = ctypes.addressof(buf)
        offset = 0
        raw_procs: list[dict[str, Any]] = []

        while True:
            spi = SYSTEM_PROCESS_INFORMATION.from_address(base_addr + offset)
            pid = int(spi.UniqueProcessId or 0)
            ppid = int(spi.InheritedFromUniqueProcessId or 0)
            if pid == 0:
                name = "System Idle"
            elif spi.ImageName.Buffer and spi.ImageName.Length:
                name = ctypes.wstring_at(spi.ImageName.Buffer, spi.ImageName.Length // 2)
            else:
                name = "System"

            ws = int(spi.WorkingSetSize)
            # WorkingSetPrivateSize 偶尔为负或 0（如 Idle），做安全下限钳制
            priv_ws = max(0, int(spi.WorkingSetPrivateSize))
            if priv_ws == 0 and ws > 0 and pid > 4:
                priv_ws = min(ws, int(spi.PrivatePageCount))
            commit = max(int(spi.PrivatePageCount), int(spi.PagefileUsage))
            create_time = int(spi.CreateTime)

            raw_procs.append({
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "name_lower": name.lower(),
                "working_set_bytes": ws,
                "private_ws_bytes": priv_ws,
                "shared_ws_bytes": max(0, ws - priv_ws),
                "commit_bytes": commit,
                "peak_ws_bytes": int(spi.PeakWorkingSetSize),
                "paged_pool_bytes": int(spi.QuotaPagedPoolUsage),
                "nonpaged_pool_bytes": int(spi.QuotaNonPagedPoolUsage),
                "handles": int(spi.HandleCount),
                "threads": int(spi.NumberOfThreads),
                "create_time": create_time,
                "exe_path": "",
                "protected": (name.lower() in PROTECTED_PROCESS_NAMES) or (pid <= 4) or (pid == self._own_pid),
            })

            if spi.NextEntryOffset == 0:
                break
            offset += int(spi.NextEntryOffset)

        # 仅为有效占用前 80 个进程按需补全路径（命中缓存几乎零开销）
        top_for_path = sorted(
            raw_procs,
            key=lambda p: max(p["private_ws_bytes"], p["commit_bytes"]),
            reverse=True,
        )[:80]
        for proc in top_for_path:
            if proc["pid"] > 4:
                proc["exe_path"] = self._query_exe_path(proc["pid"], proc["create_time"])

        return raw_procs

    def get_wsl_info(
        self,
        has_vmmem: bool,
        *,
        force: bool = False,
        min_interval_sec: float = 120.0,
    ) -> dict[str, Any]:
        """读取 WSL 内部内存信息。

        默认采用防续命长间隔（120s > .wslconfig vmIdleTimeout 60s），
        避免周期性调用 wsl.exe 不断重置 WSL 空闲休眠倒计时；
        且当 vmmemWSL 不存在时绝不调用 wsl.exe，绝不误唤醒休眠中的 WSL。
        """
        now = time.time()
        with self._wsl_lock:
            cached = dict(self._wsl_cache)
            elapsed = now - float(self._wsl_cache.get("updated_at", 0.0))
            should_refresh = (
                has_vmmem
                and (not self._wsl_probing)
                and (force or self._wsl_cache.get("updated_at", 0.0) == 0.0 or elapsed >= min_interval_sec)
            )
            if should_refresh:
                self._wsl_probing = True

        if not has_vmmem:
            return {
                "available": False,
                "running": False,
                "updated_at": now,
                "mem_total_bytes": 0,
                "mem_available_bytes": 0,
                "mem_used_bytes": 0,
                "buffers_bytes": 0,
                "cached_bytes": 0,
                "anon_pages_bytes": 0,
                "swap_used_bytes": 0,
                "top_processes": [],
                "error": "",
            }

        if should_refresh:
            if force:
                self._probe_wsl_worker()
                with self._wsl_lock:
                    cached = dict(self._wsl_cache)
            else:
                t = threading.Thread(target=self._probe_wsl_worker, name="memscope-wsl-probe", daemon=True)
                t.start()

        cached["running"] = True
        return cached

    def _run_wsl_cmd_bytes(self, args: list[str], timeout: float = 1.8) -> bytes:
        proc = subprocess.Popen(
            ["wsl.exe", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            out, _ = proc.communicate(timeout=timeout)
            return out if proc.returncode == 0 else b""
        except subprocess.TimeoutExpired:
            # 整树回收防孤儿 wsl.exe 卡死
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                    timeout=2.0,
                )
            except Exception:
                proc.kill()
            return b""

    def _probe_wsl_worker(self) -> None:
        result: dict[str, Any] = {
            "available": False,
            "updated_at": time.time(),
            "mem_total_bytes": 0,
            "mem_available_bytes": 0,
            "mem_used_bytes": 0,
            "buffers_bytes": 0,
            "cached_bytes": 0,
            "anon_pages_bytes": 0,
            "swap_used_bytes": 0,
            "top_processes": [],
            "error": "",
        }
        try:
            script = (
                "cat /proc/meminfo; echo '---PS---'; "
                "ps -eo pid,rss,comm --sort=-rss 2>/dev/null | head -n 9"
            )
            raw = self._run_wsl_cmd_bytes(["-e", "sh", "-c", script], timeout=2.0)
            text = raw.decode("utf-8", errors="replace")
            if "MemTotal:" in text:
                parts = text.split("---PS---", 1)
                mem_part = parts[0]
                ps_part = parts[1] if len(parts) > 1 else ""
                kv: dict[str, int] = {}
                for line in mem_part.splitlines():
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    toks = v.strip().split()
                    if toks and toks[0].isdigit():
                        kv[k.strip()] = int(toks[0]) * 1024

                mem_total = kv.get("MemTotal", 0)
                mem_avail = kv.get("MemAvailable", kv.get("MemFree", 0))
                buffers = kv.get("Buffers", 0)
                cached = kv.get("Cached", 0) + kv.get("SReclaimable", 0)
                anon = kv.get("AnonPages", 0)
                swap_total = kv.get("SwapTotal", 0)
                swap_free = kv.get("SwapFree", 0)

                top_procs: list[dict[str, Any]] = []
                for line in ps_part.splitlines()[1:]:
                    cols = line.strip().split(None, 2)
                    if len(cols) == 3 and cols[0].isdigit() and cols[1].isdigit():
                        rss_b = int(cols[1]) * 1024
                        if rss_b > 0:
                            top_procs.append({
                                "pid": int(cols[0]),
                                "rss_bytes": rss_b,
                                "name": cols[2].strip(),
                            })

                result.update({
                    "available": True,
                    "mem_total_bytes": mem_total,
                    "mem_available_bytes": mem_avail,
                    "mem_used_bytes": max(0, mem_total - mem_avail),
                    "buffers_bytes": buffers,
                    "cached_bytes": cached,
                    "anon_pages_bytes": anon,
                    "swap_used_bytes": max(0, swap_total - swap_free),
                    "top_processes": top_procs[:6],
                })
        except Exception as exc:
            result["error"] = str(exc)
        finally:
            with self._wsl_lock:
                self._wsl_cache = result
                self._wsl_probing = False


def trim_process_working_set(pid: int) -> dict[str, Any]:
    """安全无损释放单个进程闲置工作集（不杀进程）."""
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "pid": pid, "message": "系统或自身进程不允许操作"}
    handle = _kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, False, pid
    )
    if not handle:
        err = ctypes.get_last_error()
        return {"ok": False, "pid": pid, "message": f"权限不足或进程已退出 (Win32 error {err})"}
    try:
        ok = bool(_psapi.EmptyWorkingSet(handle))
        if ok:
            return {"ok": True, "pid": pid, "message": "已安全瘦身工作集"}
        err = ctypes.get_last_error()
        return {"ok": False, "pid": pid, "message": f"EmptyWorkingSet 失败 (error {err})"}
    finally:
        _kernel32.CloseHandle(handle)


def trim_group_working_sets(processes: list[dict[str, Any]], group_key: str) -> dict[str, Any]:
    """对指定非受保护应用组的所有进程执行安全工作集瘦身."""
    gk = str(group_key or "").lower().strip()
    if not gk:
        return {"ok": False, "message": "缺少应用组名称 (group_key)", "trimmed_count": 0, "failed_count": 0}
    if gk in PROTECTED_PROCESS_NAMES:
        return {"ok": False, "message": f"受保护关键进程 ({gk}) 禁止操作", "trimmed_count": 0, "failed_count": 0}
    matched = [p for p in processes if p["name_lower"] == gk]
    if not matched:
        return {"ok": False, "message": f"未找到运行中的应用组 {gk}", "trimmed_count": 0, "failed_count": 0}
    trimmed, failed, skipped = 0, 0, 0
    for p in matched:
        if p["protected"]:
            skipped += 1
            continue
        r = trim_process_working_set(p["pid"])
        if r["ok"]:
            trimmed += 1
        else:
            failed += 1
    ok = trimmed > 0
    return {
        "ok": ok,
        "group_key": gk,
        "trimmed_count": trimmed,
        "skipped_count": skipped,
        "failed_count": failed,
        "message": (
            f"已对 {gk} 的 {trimmed} 个进程执行无损工作集瘦身"
            + (f"（跳过受保护 {skipped} 个）" if skipped else "")
            + (f"（受限 {failed} 个）" if failed else "")
        ),
    }


def drop_wsl_page_cache(timeout: float = 6.0) -> dict[str, Any]:
    """无损回收 WSL2 内部 Linux 文件页缓存（不关闭 WSL，不中断运行中的 Linux 进程）."""
    proc = subprocess.Popen(
        [
            "wsl.exe",
            "-u",
            "root",
            "-e",
            "sh",
            "-c",
            "sync && echo 3 > /proc/sys/vm/drop_caches && echo OK",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=CREATE_NO_WINDOW,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
        out_txt = out.decode("utf-8", errors="replace").strip()
        if proc.returncode == 0 and "OK" in out_txt:
            return {
                "ok": True,
                "message": "已无损清理 WSL2 Linux 页缓存 (drop_caches)，所有 WSL 进程均保持运行",
            }
        err_txt = err.decode("utf-8", errors="replace").replace("\x00", "").strip()[:180]
        return {
            "ok": False,
            "message": f"WSL 缓存回收返回 code={proc.returncode}: {err_txt or out_txt or '未知错误'}",
        }
    except subprocess.TimeoutExpired:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                timeout=2.0,
            )
        except Exception:
            proc.kill()
        return {"ok": False, "message": f"WSL 缓存回收超时（>{timeout:.0f}s），已安全取消"}
    except Exception as exc:
        return {"ok": False, "message": f"WSL 缓存回收异常: {exc}"}


def trim_all_safe_working_sets(
    processes: list[dict[str, Any]],
    min_mb: float = 30.0,
    *,
    protect_foreground: bool = True,
    exclude_names: set[str] | None = None,
    allowlist_only: frozenset[str] | None = None,
) -> dict[str, Any]:
    """对非保护、非前台进程执行安全工作集瘦身；训练期传入 allowlist_only 仅裁纯桌面非生产进程."""
    threshold = int(min_mb * 1024 * 1024)
    excluded = {n.lower() for n in (exclude_names or set())}
    fg_pid = get_foreground_pid() if protect_foreground else 0
    fg_name = ""
    if fg_pid > 0:
        for p in processes:
            if p["pid"] == fg_pid:
                fg_name = p["name_lower"]
                break
        if fg_name:
            excluded.add(fg_name)

    trimmed = 0
    skipped = 0
    failed = 0
    trimmed_names: set[str] = set()
    for proc in processes:
        nl = proc["name_lower"]
        if (
            proc["protected"]
            or proc["working_set_bytes"] < threshold
            or (fg_pid > 0 and proc["pid"] == fg_pid)
            or nl in excluded
            or (allowlist_only is not None and nl not in allowlist_only)
        ):
            skipped += 1
            continue
        res = trim_process_working_set(proc["pid"])
        if res["ok"]:
            trimmed += 1
            trimmed_names.add(proc["name"])
        else:
            failed += 1
    fg_note = f"（已保护前台应用 {fg_name}）" if fg_name else ""
    mode_note = "纯桌面白名单" if allowlist_only is not None else "后台非保护"
    names_note = f" [{', '.join(sorted(trimmed_names)[:5])}]" if trimmed_names else ""
    return {
        "ok": True,
        "trimmed_count": trimmed,
        "skipped_count": skipped,
        "failed_count": failed,
        "trimmed_names": sorted(trimmed_names),
        "foreground_protected": fg_name,
        "message": f"已安全瘦身 {trimmed} 个{mode_note}进程工作集{names_note}{fg_note}（跳过 {skipped} 个，受限 {failed} 个）",
    }


def purge_standby_list() -> dict[str, Any]:
    """清理 Windows Standby List 备用缓存（需管理员权限 + SeProfileSingleProcessPrivilege）."""
    if not is_admin():
        return {
            "ok": False,
            "requires_admin": True,
            "message": "清理系统 Standby 备用列表需要管理员权限。可用管理员身份运行 run.py 或使用“安全工作集瘦身”。",
        }
    _enable_privilege("SeProfileSingleProcessPrivilege")
    cmd = ctypes.c_int(MEMORY_PURGE_STANDBY_LIST)
    st = _ntdll.NtSetSystemInformation(
        SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
        ctypes.byref(cmd),
        ctypes.sizeof(cmd),
    )
    if st == 0:
        return {"ok": True, "requires_admin": False, "message": "已成功清理系统 Standby 备用缓存列表"}
    return {
        "ok": False,
        "requires_admin": False,
        "message": f"NtSetSystemInformation 返回 NTSTATUS={hex(st & 0xFFFFFFFF)}",
    }


def terminate_process_safe(pid: int, name_hint: str = "") -> dict[str, Any]:
    """安全终止用户显式选定的非受保护进程."""
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "pid": pid, "message": "禁止结束系统核心或监控工具自身进程"}
    if name_hint and name_hint.lower() in PROTECTED_PROCESS_NAMES:
        return {"ok": False, "pid": pid, "message": f"受保护关键进程 ({name_hint}) 禁止直接结束"}
    handle = _kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        return {"ok": False, "pid": pid, "message": f"无法打开进程句柄 (Win32 error {err})"}
    try:
        ok = bool(_kernel32.TerminateProcess(handle, 1))
        if ok:
            return {"ok": True, "pid": pid, "message": f"已结束进程 PID={pid}"}
        err = ctypes.get_last_error()
        return {"ok": False, "pid": pid, "message": f"结束进程失败 (Win32 error {err})"}
    finally:
        _kernel32.CloseHandle(handle)
