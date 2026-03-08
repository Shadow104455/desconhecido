#!/usr/bin/env python3
"""Agente de Manutenção Inteligente para Windows.

Evoluções principais:
- Storage agnostic via interface abstrata de backend.
- Cleanup com exponential backoff + jitter e remoção paralela controlada.
- API de controle (FastAPI opcional): /status, /config, /trigger, /metrics, /logs/stream, /dashboard.
- Estado resiliente com sanity check e auto-recuperação de runtime_state.
- Lock de arquivo para evitar múltiplas instâncias e corrida de estado.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import json
import logging
import logging.handlers
import math
import os
import queue
import random
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from ctypes import POINTER, Structure, byref, c_uint, c_void_p, sizeof
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

ASYNCIO_IMPORT_ERROR: Exception | None = None
try:
    import asyncio
except ModuleNotFoundError as exc:  # pragma: no cover
    asyncio = None  # type: ignore
    ASYNCIO_IMPORT_ERROR = exc

PSUTIL_IMPORT_ERROR: Exception | None = None
try:
    import psutil
except ModuleNotFoundError as exc:  # pragma: no cover
    psutil = None  # type: ignore
    PSUTIL_IMPORT_ERROR = exc

try:
    import yaml  # type: ignore
except Exception:
    yaml = None

try:
    import pystray  # type: ignore
    from PIL import Image, ImageDraw  # type: ignore
except Exception:
    pystray = None
    Image = None
    ImageDraw = None

try:
    from fastapi import FastAPI, Header, HTTPException
    from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
    import uvicorn
except Exception:
    FastAPI = None
    Header = None
    HTTPException = None
    HTMLResponse = None
    PlainTextResponse = None
    StreamingResponse = None
    uvicorn = None

APP_NAME = "DesempenhoMonitor"
APP_DIR = Path(os.getenv("APPDATA", ".")) / APP_NAME
LOG_FILE = APP_DIR / "monitor.log"
REPORT_FILE = APP_DIR / "weekly_report.json"
STATE_FILE = APP_DIR / "runtime_state.json"
LOCK_FILE = APP_DIR / "agent.lock"
ICON_FILE = APP_DIR / "app_icon.ico"

SCHEME_GUIDS = {
    "high": "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
    "balanced": "381b4222-f694-41f0-9685-ff5bb260df2e",
    "saver": "a1841308-3541-4fab-bc81-f71556f20b4a",
}

FILE_SHARE_NONE = 0
GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
THREAD_PRIORITY_HIGHEST = 2
THREAD_PRIORITY_NORMAL = 0
SystemMemoryListInformation = 80
MemoryPurgeStandbyList = 4


@dataclass
class Thresholds:
    cleanup_interval_s: int = 25 * 60
    telemetry_interval_s: int = 15
    cpu_high: float = 80.0
    balanced_max: float = 75.0
    low_min: float = 10.0
    low_max: float = 20.0
    idle_saver_min: int = 80
    free_ram_min_pct: float = 10.0
    io_latency_max_ms: float = 5.0
    cleanup_retry_delay_ms: int = 700
    cleanup_backoff_max_s: int = 3600
    cleanup_parallel_workers: int = 4
    watchdog_stall_s: int = 120
    watchdog_rss_mb: float = 250.0


@dataclass
class Config:
    heavy_processes: list[str] = field(default_factory=lambda: ["valorant.exe", "cs2.exe", "premierepro.exe", "acad.exe"])
    blacklist_processes: list[str] = field(default_factory=lambda: ["msmpeng.exe", "system", "registry"])
    protected_hashes: list[str] = field(default_factory=list)
    verbose_cleanup_failures: bool = False
    api_enabled: bool = True
    api_host: str = "127.0.0.1"
    api_port: int = 8765
    api_key: str = ""
    thresholds: Thresholds = field(default_factory=Thresholds)


@dataclass
class Stats:
    cleaned_items: int = 0
    cleaned_bytes: int = 0
    cleanup_failed_items: int = 0
    deferred_cleanups: int = 0
    turbo_seconds: int = 0
    cleanup_runs: int = 0
    cleanup_success_runs: int = 0
    cleaned_age_seconds_total: float = 0.0


@dataclass
class Metrics:
    cpu: float
    ram: float
    swap: float
    idle_min: float
    free_ram_pct: float
    disk_latency_ms: float


@dataclass
class StorageEntry:
    path: Path
    is_dir: bool
    size: int
    mtime: float


class StorageBackend(ABC):
    @abstractmethod
    def list_entries(self, target: str) -> list[StorageEntry]:
        raise NotImplementedError

    @abstractmethod
    def delete_entry(self, entry: StorageEntry) -> tuple[bool, int]:
        raise NotImplementedError

    @abstractmethod
    def entry_exists(self, entry: StorageEntry) -> bool:
        raise NotImplementedError


class LocalFilesystemBackend(StorageBackend):
    def list_entries(self, target: str) -> list[StorageEntry]:
        root = Path(target)
        if not root.exists():
            return []
        entries: list[StorageEntry] = []
        for p in root.iterdir():
            try:
                st = p.stat()
                entries.append(StorageEntry(path=p, is_dir=p.is_dir(), size=st.st_size if p.is_file() else 0, mtime=st.st_mtime))
            except Exception:
                continue
        return entries

    def delete_entry(self, entry: StorageEntry) -> tuple[bool, int]:
        try:
            if entry.path.is_file() or entry.path.is_symlink():
                size = entry.path.stat().st_size
                entry.path.unlink(missing_ok=True)
                return (not entry.path.exists()), size
            if entry.path.is_dir():
                total = 0
                for f in entry.path.rglob("*"):
                    if f.is_file():
                        total += f.stat().st_size
                shutil.rmtree(entry.path, ignore_errors=True)
                return (not entry.path.exists()), total
            return False, 0
        except Exception:
            return False, 0

    def entry_exists(self, entry: StorageEntry) -> bool:
        return entry.path.exists()


class S3StorageBackend(StorageBackend):  # stub para extensão futura
    def list_entries(self, target: str) -> list[StorageEntry]:
        raise NotImplementedError("S3 backend ainda não implementado")

    def delete_entry(self, entry: StorageEntry) -> tuple[bool, int]:
        raise NotImplementedError

    def entry_exists(self, entry: StorageEntry) -> bool:
        raise NotImplementedError


class AgentFileLock:
    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self.fd = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = open(self.lock_path, "a+")
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(self.fd.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(self.fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def release(self) -> None:
        if not self.fd:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self.fd.seek(0)
                msvcrt.locking(self.fd.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.fd.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        self.fd.close()
        self.fd = None


class GUID(Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]


class LASTINPUTINFO(Structure):
    _fields_ = [("cbSize", c_uint), ("dwTime", c_uint)]


class SYSTEM_MEMORY_LIST_COMMAND(Structure):
    _fields_ = [("Command", ctypes.c_int)]


class WinAPI:
    @staticmethod
    def is_admin() -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    @staticmethod
    def guid_from_str(v: str) -> GUID:
        return GUID.from_buffer_copy(uuid.UUID(v).bytes_le)

    @staticmethod
    def get_active_plan() -> str | None:
        powr = ctypes.WinDLL("PowrProf.dll")
        k32 = ctypes.WinDLL("Kernel32.dll")
        ptr = POINTER(GUID)()
        code = powr.PowerGetActiveScheme(c_void_p(0), byref(ptr))
        if code != 0 or not ptr:
            return None
        try:
            active = str(uuid.UUID(bytes_le=bytes(ctypes.string_at(ptr, sizeof(GUID)))))
            for name, guid in SCHEME_GUIDS.items():
                if guid == active:
                    return name
            return None
        finally:
            k32.LocalFree(ptr)

    @staticmethod
    def set_active_plan(name: str) -> bool:
        powr = ctypes.WinDLL("PowrProf.dll")
        guid = WinAPI.guid_from_str(SCHEME_GUIDS[name])
        return powr.PowerSetActiveScheme(c_void_p(0), byref(guid)) == 0

    @staticmethod
    def get_idle_minutes() -> float:
        li = LASTINPUTINFO()
        li.cbSize = sizeof(LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(byref(li)):
            return 0.0
        return (ctypes.windll.kernel32.GetTickCount() - li.dwTime) / 1000 / 60

    @staticmethod
    def get_foreground_process() -> str:
        hwnd = ctypes.windll.user32.GetForegroundWindow()
        if not hwnd:
            return ""
        pid = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, byref(pid))
        if pid.value <= 0:
            return ""
        try:
            return psutil.Process(pid.value).name().lower()
        except Exception:
            return ""

    @staticmethod
    def empty_working_set(pid: int) -> None:
        k32 = ctypes.WinDLL("Kernel32.dll")
        psapi = ctypes.WinDLL("Psapi.dll")
        h = k32.OpenProcess(0x0010 | 0x0400, False, pid)
        if h:
            psapi.EmptyWorkingSet(h)
            k32.CloseHandle(h)

    @staticmethod
    def purge_standby_list() -> None:
        ntdll = ctypes.WinDLL("ntdll.dll")
        cmd = SYSTEM_MEMORY_LIST_COMMAND(Command=MemoryPurgeStandbyList)
        ntdll.NtSetSystemInformation(SystemMemoryListInformation, byref(cmd), ctypes.sizeof(cmd))

    @staticmethod
    def is_file_locked(path: Path) -> bool:
        k32 = ctypes.WinDLL("Kernel32.dll")
        h = k32.CreateFileW(str(path), GENERIC_READ, FILE_SHARE_NONE, None, OPEN_EXISTING, 0, None)
        if h == INVALID_HANDLE_VALUE:
            return True
        k32.CloseHandle(h)
        return False


class QueueLogHandler(logging.Handler):
    def __init__(self, q: queue.Queue[str]) -> None:
        super().__init__()
        self.q = q

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.q.put_nowait(self.format(record))
        except Exception:
            pass


class Agent:
    def __init__(self, cfg: Config, config_path: Path | None, hide_console: bool) -> None:
        self.cfg = cfg
        self.config_path = config_path
        self.hide_console = hide_console
        self.storage: StorageBackend = LocalFilesystemBackend()
        self.running = True
        self.current_plan = WinAPI.get_active_plan() or "balanced"
        self.manual_plan: str | None = None
        self.stats = Stats()
        self.last_cleanup = 0.0
        self.backoff_s = 0
        self.last_heartbeat = time.time()
        self.last_report = time.time()
        self.cleanup_lock = asyncio.Lock()
        self.clean_now_event = asyncio.Event()
        self.reload_config_event = asyncio.Event()
        self.state_lock = threading.Lock()
        self.log_queue: queue.Queue[str] = queue.Queue(maxsize=1000)
        self.known_pids = set(psutil.pids())
        self.loop: asyncio.AbstractEventLoop | None = None
        self.tray_icon = None
        self.tray_thread: threading.Thread | None = None
        self.executor = ThreadPoolExecutor(max_workers=max(2, self.cfg.thresholds.cleanup_parallel_workers))
        self._config_mtime = self.config_path.stat().st_mtime if self.config_path and self.config_path.exists() else 0.0

        APP_DIR.mkdir(parents=True, exist_ok=True)
        self.logger = self._make_logger()
        self._sanity_check_runtime_state()
        self._load_runtime_state()
        self.api_thread: threading.Thread | None = None

    def _make_logger(self) -> logging.Logger:
        lg = logging.getLogger(APP_NAME)
        lg.setLevel(logging.INFO)
        lg.handlers.clear()
        fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        sh = logging.StreamHandler(sys.stdout)
        fh = logging.handlers.RotatingFileHandler(LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8")
        qh = QueueLogHandler(self.log_queue)
        for h in (sh, fh, qh):
            h.setFormatter(fmt)
            lg.addHandler(h)
        return lg

    def _sanity_check_runtime_state(self) -> None:
        if not STATE_FILE.exists():
            return
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "last_cleanup" not in data:
                raise ValueError("schema inválido")
        except Exception:
            bad = STATE_FILE.with_suffix(".corrupted.json")
            try:
                STATE_FILE.replace(bad)
            except Exception:
                pass
            recovery = {
                "last_cleanup": max(APP_DIR.stat().st_mtime, LOG_FILE.stat().st_mtime if LOG_FILE.exists() else 0),
                "cleanup_backoff_s": 0,
                "updated_at": int(time.time()),
            }
            STATE_FILE.write_text(json.dumps(recovery, ensure_ascii=False, indent=2), encoding="utf-8")

    def _load_runtime_state(self) -> None:
        try:
            if not STATE_FILE.exists():
                return
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            self.last_cleanup = float(data.get("last_cleanup", 0.0))
            self.backoff_s = int(data.get("cleanup_backoff_s", 0))
        except Exception:
            self.last_cleanup = 0.0
            self.backoff_s = 0

    def _save_runtime_state(self) -> None:
        with self.state_lock:
            payload = {"last_cleanup": self.last_cleanup, "cleanup_backoff_s": self.backoff_s, "updated_at": int(time.time())}
            try:
                STATE_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass

    def set_plan(self, plan: str) -> None:
        if plan == self.current_plan:
            return
        if WinAPI.set_active_plan(plan):
            self.current_plan = plan
            self.logger.info("Plano => %s", plan)

    def _exponential_backoff_jitter(self) -> int:
        base = max(30, self.backoff_s or 30)
        doubled = min(base * 2, self.cfg.thresholds.cleanup_backoff_max_s)
        jitter = random.randint(0, max(1, doubled // 4))
        return min(doubled + jitter, self.cfg.thresholds.cleanup_backoff_max_s)

    def _is_protected_executable(self, p: Path) -> bool:
        if p.suffix.lower() not in {".exe", ".msi", ".cmd", ".bat"}:
            return False
        try:
            if time.time() - p.stat().st_mtime < 7200:
                return True
        except Exception:
            return True
        if WinAPI.is_file_locked(p):
            return True
        digest = self._sha256(p)
        return digest in {h.lower() for h in self.cfg.protected_hashes}

    @staticmethod
    def _sha256(path: Path) -> str:
        try:
            h = hashlib.sha256()
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            return h.hexdigest().lower()
        except Exception:
            return ""

    def cleanup_targets(self) -> list[tuple[str, str, bool]]:
        out: list[tuple[str, str, bool]] = []
        for env, label in (("TEMP", "TEMP"), ("TMP", "TMP"), ("LOCALAPPDATA", "LOCALAPPDATA_TEMP")):
            v = os.getenv(env)
            if not v:
                continue
            out.append((label, str(Path(v) / "Temp" if env == "LOCALAPPDATA" else Path(v)), False))
        out.extend([
            ("WINDOWS_TEMP", r"C:\Windows\Temp", False),
            ("PREFETCH", r"C:\Windows\Prefetch", False),
        ])
        if WinAPI.is_admin():
            local = os.getenv("LOCALAPPDATA")
            if local:
                out.extend([
                    ("NVIDIA_SHADER", str(Path(local) / "NVIDIA" / "DXCache"), False),
                    ("AMD_SHADER", str(Path(local) / "AMD" / "DxCache"), False),
                ])
            out.append(("EVTX_OLD", r"C:\Windows\System32\winevt\Logs", True))
        return out

    def _delete_entry_guarded(self, entry: StorageEntry, only_old_evtx: bool) -> tuple[bool, int, bool, float]:
        if entry.path == Path(getattr(sys, "_MEIPASS", "")):
            return False, 0, False, 0.0
        if only_old_evtx and entry.path.suffix.lower() == ".evtx":
            if time.time() - entry.mtime < 30 * 86400:
                return False, 0, False, 0.0
        if self._is_protected_executable(entry.path):
            return False, 0, True, 0.0
        ok, size = self.storage.delete_entry(entry)
        age_s = max(0.0, time.time() - entry.mtime)
        return ok, size, True, age_s

    async def cleanup_once(self, forced: bool = False) -> None:
        if self.cleanup_lock.locked():
            return
        async with self.cleanup_lock:
            removed = 0
            failed = 0
            freed = 0
            pending: list[tuple[StorageEntry, bool]] = []

            for _, target, only_old_evtx in self.cleanup_targets():
                for entry in self.storage.list_entries(target):
                    pending.append((entry, only_old_evtx))

            sem = asyncio.Semaphore(max(1, self.cfg.thresholds.cleanup_parallel_workers))

            async def run_one(entry: StorageEntry, old_evtx: bool) -> tuple[bool, int, bool, float]:
                async with sem:
                    return await asyncio.get_running_loop().run_in_executor(
                        self.executor, self._delete_entry_guarded, entry, old_evtx
                    )

            results = await asyncio.gather(*(run_one(e, o) for e, o in pending), return_exceptions=False)

            retry_list: list[tuple[StorageEntry, bool]] = []
            cleaned_age_total = 0.0
            for (entry, old_evtx), (ok, size, attempted, age_s) in zip(pending, results):
                if not attempted:
                    continue
                if ok:
                    removed += 1
                    freed += size
                    cleaned_age_total += age_s
                else:
                    failed += 1
                    retry_list.append((entry, old_evtx))

            if retry_list:
                await asyncio.sleep(self.cfg.thresholds.cleanup_retry_delay_ms / 1000)
                retry_results = await asyncio.gather(*(run_one(e, o) for e, o in retry_list), return_exceptions=False)
                for ok, size, attempted, age_s in retry_results:
                    if not attempted:
                        continue
                    if ok:
                        removed += 1
                        failed = max(0, failed - 1)
                        freed += size
                        cleaned_age_total += age_s

            self.stats.cleaned_items += removed
            self.stats.cleaned_bytes += freed
            self.stats.cleanup_failed_items += failed
            self.stats.cleaned_age_seconds_total += cleaned_age_total
            self.stats.cleanup_runs += 1
            if failed == 0:
                self.stats.cleanup_success_runs += 1
            mb = freed / (1024 * 1024)
            self.logger.info("Limpeza %s: %s itens, %.2f MB", "manual" if forced else "agendada", removed, mb)
            if self.cfg.verbose_cleanup_failures and failed:
                self.logger.info("Falhas de limpeza (modo verboso): %s", failed)

    def collect_metrics(self) -> Metrics:
        vm = psutil.virtual_memory()
        io = psutil.disk_io_counters()
        lat = 0.0
        if io:
            count = max(io.read_count + io.write_count, 1)
            lat = (io.read_time + io.write_time) / count
        return Metrics(
            cpu=psutil.cpu_percent(interval=0.2),
            ram=vm.percent,
            swap=psutil.swap_memory().percent,
            idle_min=WinAPI.get_idle_minutes(),
            free_ram_pct=100 - vm.percent,
            disk_latency_ms=lat,
        )

    def decide_plan(self, m: Metrics, fg: str) -> str:
        t = self.cfg.thresholds
        if self.manual_plan:
            return self.manual_plan
        if fg in {p.lower() for p in self.cfg.heavy_processes}:
            return "high"
        if m.idle_min >= t.idle_saver_min:
            return "saver"
        if any(t.low_min <= v <= t.low_max for v in (m.cpu, m.ram, m.swap)):
            return "saver"
        if any(v >= t.cpu_high for v in (m.cpu, m.ram, m.swap)):
            return "high"
        if all(v <= t.balanced_max for v in (m.cpu, m.ram, m.swap)):
            return "balanced"
        return "balanced"

    def optimize_memory(self, m: Metrics) -> None:
        if m.free_ram_pct >= self.cfg.thresholds.free_ram_min_pct:
            return
        blacklist = {p.lower() for p in self.cfg.blacklist_processes}
        for proc in psutil.process_iter(attrs=["pid", "name", "cpu_percent"]):
            try:
                if (proc.info.get("name") or "").lower() in blacklist:
                    continue
                if (proc.info.get("cpu_percent") or 0.0) > 1.0:
                    continue
                WinAPI.empty_working_set(int(proc.info["pid"]))
            except Exception:
                continue
        if WinAPI.is_admin():
            WinAPI.purge_standby_list()

    def _load_config_runtime(self) -> None:
        if not self.config_path or not self.config_path.exists():
            return
        raw = self.config_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw) if self.config_path.suffix.lower() in {".yaml", ".yml"} and yaml is not None else json.loads(raw)
        th = Thresholds(**{**asdict(self.cfg.thresholds), **(data.get("thresholds") or {})})
        self.cfg.verbose_cleanup_failures = bool(data.get("verbose_cleanup_failures", self.cfg.verbose_cleanup_failures))
        self.cfg.thresholds = th

    async def config_watch_loop(self) -> None:
        while self.running:
            if self.reload_config_event.is_set():
                self.reload_config_event.clear()
                try:
                    self._load_config_runtime()
                    self.logger.info("Config recarregada via evento.")
                except Exception as exc:
                    self.logger.warning("Falha ao recarregar config: %s", exc)

            if self.config_path and self.config_path.exists():
                mtime = self.config_path.stat().st_mtime
                if mtime > self._config_mtime:
                    self._config_mtime = mtime
                    try:
                        self._load_config_runtime()
                        self.logger.info("Config recarregada por alteração de arquivo.")
                    except Exception as exc:
                        self.logger.warning("Falha ao recarregar config: %s", exc)
            await asyncio.sleep(2)

    async def telemetry_loop(self) -> None:
        t = self.cfg.thresholds
        while self.running:
            fg = await asyncio.to_thread(WinAPI.get_foreground_process)
            m = await asyncio.to_thread(self.collect_metrics)
            self.set_plan(self.decide_plan(m, fg))
            if fg in {p.lower() for p in self.cfg.heavy_processes}:
                self.stats.turbo_seconds += t.telemetry_interval_s
            self.optimize_memory(m)
            self.last_heartbeat = time.time()
            await asyncio.sleep(t.telemetry_interval_s)

    async def cleanup_loop(self) -> None:
        while self.running:
            now = time.time()
            interval = max(self.cfg.thresholds.cleanup_interval_s, self.backoff_s)
            if now - self.last_cleanup >= interval:
                m = await asyncio.to_thread(self.collect_metrics)
                fg = await asyncio.to_thread(WinAPI.get_foreground_process)
                heavy = fg in {p.lower() for p in self.cfg.heavy_processes}
                if heavy or m.disk_latency_ms > self.cfg.thresholds.io_latency_max_ms:
                    self.stats.deferred_cleanups += 1
                    self.backoff_s = self._exponential_backoff_jitter()
                else:
                    await self.cleanup_once(False)
                    self.last_cleanup = time.time()
                    self.backoff_s = 0
                    self._save_runtime_state()

            if self.clean_now_event.is_set():
                self.clean_now_event.clear()
                await self.cleanup_once(True)
                self.last_cleanup = time.time()
                self.backoff_s = 0
                self._save_runtime_state()

            await asyncio.sleep(1)

    async def watchdog_loop(self) -> None:
        while self.running:
            rss_mb = psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)
            stalled = (time.time() - self.last_heartbeat) > self.cfg.thresholds.watchdog_stall_s
            if stalled or rss_mb > self.cfg.thresholds.watchdog_rss_mb:
                self.logger.warning("Watchdog: reinício solicitado (rss=%.1f stalled=%s)", rss_mb, stalled)
                self.restart_self()
                return
            await asyncio.sleep(30)

    def prometheus_metrics(self) -> str:
        success_ratio = (self.stats.cleanup_success_runs / self.stats.cleanup_runs) if self.stats.cleanup_runs else 1.0
        avg_retention_h = 0.0
        if self.stats.cleaned_items:
            avg_retention_h = (self.stats.cleaned_age_seconds_total / max(self.stats.cleaned_items, 1)) / 3600.0
        lines = [
            f"agent_cleanup_runs_total {self.stats.cleanup_runs}",
            f"agent_cleanup_success_ratio {success_ratio:.6f}",
            f"agent_cleanup_failed_items_total {self.stats.cleanup_failed_items}",
            f"agent_cleanup_removed_items_total {self.stats.cleaned_items}",
            f"agent_cleanup_freed_bytes_total {self.stats.cleaned_bytes}",
            f"agent_cleanup_backoff_seconds {self.backoff_s}",
            f"agent_cleanup_mean_retention_hours {avg_retention_h:.6f}",
        ]
        return "\n".join(lines) + "\n"

    def status_snapshot(self) -> dict[str, Any]:
        success_ratio = (self.stats.cleanup_success_runs / self.stats.cleanup_runs) if self.stats.cleanup_runs else 1.0
        mean_retention_h = (
            (self.stats.cleaned_age_seconds_total / max(self.stats.cleaned_items, 1)) / 3600.0
            if self.stats.cleaned_items
            else 0.0
        )
        return {
            "plan": self.current_plan,
            "backoff_s": self.backoff_s,
            "cleanup_success_ratio": round(success_ratio, 4),
            "cleanup_mean_retention_hours": round(mean_retention_h, 3),
            "verbose_cleanup_failures": self.cfg.verbose_cleanup_failures,
            "stats": asdict(self.stats),
            "thresholds": asdict(self.cfg.thresholds),
        }

    def _persist_config(self) -> None:
        if not self.config_path:
            return
        payload = asdict(self.cfg)
        try:
            if self.config_path.suffix.lower() in {".yaml", ".yml"} and yaml is not None:
                self.config_path.write_text(yaml.safe_dump(payload, sort_keys=False, allow_unicode=True), encoding="utf-8")
            else:
                self.config_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:
            self.logger.warning("Falha ao persistir config: %s", exc)

    def _api_auth(self, x_api_key: str | None) -> None:
        if self.cfg.api_key and x_api_key != self.cfg.api_key:
            raise HTTPException(status_code=401, detail="invalid api key")

    def start_api_server(self) -> None:
        if not self.cfg.api_enabled or FastAPI is None or uvicorn is None:
            return

        app = FastAPI(title=APP_NAME)

        @app.get("/status")
        def status(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
            self._api_auth(x_api_key)
            return self.status_snapshot()

        @app.post("/config")
        def update_config(payload: dict[str, Any], x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
            self._api_auth(x_api_key)
            if "verbose_cleanup_failures" in payload:
                self.cfg.verbose_cleanup_failures = bool(payload["verbose_cleanup_failures"])
            if "thresholds" in payload and isinstance(payload["thresholds"], dict):
                merged = {**asdict(self.cfg.thresholds), **payload["thresholds"]}
                self.cfg.thresholds = Thresholds(**merged)
            if "api_enabled" in payload:
                self.cfg.api_enabled = bool(payload["api_enabled"])
            if "api_host" in payload:
                self.cfg.api_host = str(payload["api_host"])
            if "api_port" in payload:
                self.cfg.api_port = int(payload["api_port"])
            if "api_key" in payload:
                self.cfg.api_key = str(payload["api_key"])
            self._persist_config()
            self._save_runtime_state()
            return {"ok": True, "config": asdict(self.cfg)}

        @app.post("/trigger")
        def trigger(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
            self._api_auth(x_api_key)
            if self.loop:
                self.loop.call_soon_threadsafe(self.clean_now_event.set)
            return {"ok": True}

        @app.get("/metrics")
        def metrics(x_api_key: str | None = Header(default=None)) -> PlainTextResponse:
            self._api_auth(x_api_key)
            return PlainTextResponse(self.prometheus_metrics())

        @app.get("/logs/stream")
        def logs(x_api_key: str | None = Header(default=None), token: str | None = None) -> StreamingResponse:
            self._api_auth(x_api_key or token)

            def gen():
                while True:
                    line = self.log_queue.get()
                    yield f"data: {line}\n\n"

            return StreamingResponse(gen(), media_type="text/event-stream")

        @app.get("/dashboard")
        def dashboard(token: str | None = None) -> HTMLResponse:
            if self.cfg.api_key and token != self.cfg.api_key:
                raise HTTPException(status_code=401, detail="invalid api key")
            html = """
            <html><body style='font-family:sans-serif'>
            <h2>DesempenhoMonitor</h2>
            <pre id='s'></pre>
            <button onclick='fetch("/trigger",{method:"POST"}).then(r=>r.text()).then(alert)'>Forçar limpeza</button>
            <hr/>
            <label>Verbose cleanup failures</label>
            <input id='v' type='checkbox'/>
            <button onclick='saveCfg()'>Salvar Config</button>
            <script>
            const qp = new URLSearchParams(location.search);
            const token = qp.get('token') || '';
            const hdr = token ? {'x-api-key': token} : {};
            async function tick(){
              const r=await fetch('/status',{headers:hdr});
              const j=await r.json();
              document.getElementById('s').textContent=JSON.stringify(j,null,2);
              document.getElementById('v').checked = !!j?.verbose_cleanup_failures;
            }
            async function saveCfg(){
              const body = {verbose_cleanup_failures: document.getElementById('v').checked};
              await fetch('/config',{method:'POST',headers:{'content-type':'application/json',...hdr},body:JSON.stringify(body)});
            }
            setInterval(tick,2000); tick();
            const es=new EventSource('/logs/stream' + (token ? ('?token='+encodeURIComponent(token)) : ''));
            es.onmessage=(e)=>console.log(e.data);
            </script>
            </body></html>
            """
            return HTMLResponse(html)

        config = uvicorn.Config(app=app, host=self.cfg.api_host, port=self.cfg.api_port, log_level="warning")
        server = uvicorn.Server(config)
        self.api_thread = threading.Thread(target=server.run, daemon=True)
        self.api_thread.start()
        self.logger.info("API iniciada em http://%s:%s", self.cfg.api_host, self.cfg.api_port)

    def _tray_image(self):
        if not Image or not ImageDraw:
            return None
        img = Image.new("RGB", (64, 64), (25, 25, 25))
        d = ImageDraw.Draw(img)
        color = {"high": (220, 50, 47), "balanced": (181, 137, 0), "saver": (38, 139, 210)}.get(self.current_plan, (120, 120, 120))
        d.ellipse((8, 8, 56, 56), fill=color)
        return img

    def _tray_worker(self) -> None:
        if pystray is None:
            return
        while self.running:
            try:
                def clean_now(_i, _m):
                    if self.loop:
                        self.loop.call_soon_threadsafe(self.clean_now_event.set)

                def quit_app(icon, _m):
                    self.running = False
                    icon.stop()

                menu = pystray.Menu(
                    pystray.MenuItem("Forçar Limpeza", clean_now),
                    pystray.MenuItem("Sair", quit_app),
                )
                self.tray_icon = pystray.Icon(APP_NAME, self._tray_image(), APP_NAME, menu)
                self.tray_icon.run()
            except Exception:
                time.sleep(3)
            finally:
                self.tray_icon = None

    async def tray_loop(self) -> None:
        if pystray is None or Image is None or ImageDraw is None:
            return
        while self.running:
            if self.tray_thread is None or not self.tray_thread.is_alive():
                self.tray_thread = threading.Thread(target=self._tray_worker, daemon=True)
                self.tray_thread.start()
            await asyncio.sleep(5)

    def restart_self(self) -> None:
        env = os.environ.copy()
        env["BACKGROUND_DAEMON"] = "1"
        cmd = [str(Path(sys.executable).resolve())] if getattr(sys, "frozen", False) else [str(Path(sys.executable).resolve()), str(Path(__file__).resolve())]
        cmd += ["--no-detach", "--hide-console"]
        subprocess.Popen(cmd, creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP, close_fds=True, env=env)
        os._exit(0)

    async def run(self) -> None:
        self.loop = asyncio.get_running_loop()
        if self.hide_console:
            try:
                hwnd = ctypes.windll.kernel32.GetConsoleWindow()
                if hwnd:
                    ctypes.windll.user32.ShowWindow(hwnd, 0)
            except Exception:
                pass

        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, lambda *_: self.reload_config_event.set())

        self.start_api_server()

        tasks = [
            asyncio.create_task(self.telemetry_loop()),
            asyncio.create_task(self.cleanup_loop()),
            asyncio.create_task(self.watchdog_loop()),
            asyncio.create_task(self.config_watch_loop()),
            asyncio.create_task(self.tray_loop()),
        ]
        try:
            await asyncio.gather(*tasks)
        finally:
            self.running = False
            self._save_runtime_state()
            self.executor.shutdown(wait=False)


def load_config(path: Path | None) -> Config:
    if not path or not path.exists():
        return Config()
    raw = path.read_text(encoding="utf-8")
    data: dict[str, Any]
    if path.suffix.lower() in {".yaml", ".yml"} and yaml is not None:
        data = yaml.safe_load(raw) or {}
    else:
        data = json.loads(raw)
    th = Thresholds(**{**asdict(Thresholds()), **(data.get("thresholds") or {})})
    defaults = Config()
    return Config(
        heavy_processes=data.get("heavy_processes", defaults.heavy_processes),
        blacklist_processes=data.get("blacklist_processes", defaults.blacklist_processes),
        protected_hashes=data.get("protected_hashes", defaults.protected_hashes),
        verbose_cleanup_failures=bool(data.get("verbose_cleanup_failures", defaults.verbose_cleanup_failures)),
        api_enabled=bool(data.get("api_enabled", defaults.api_enabled)),
        api_host=str(data.get("api_host", defaults.api_host)),
        api_port=int(data.get("api_port", defaults.api_port)),
        api_key=str(data.get("api_key", defaults.api_key)),
        thresholds=th,
    )


def ensure_default_icon(path: Path) -> None:
    if Image is None or ImageDraw is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return
    img = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((18, 18, 238, 238), fill=(38, 139, 210, 255))
    img.save(path, format="ICO")


def startup_shortcut_path() -> Path:
    p = Path(os.getenv("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
    p.mkdir(parents=True, exist_ok=True)
    return p / f"{APP_NAME}.lnk"


def create_startup_shortcut(target: Path, icon_path: Path) -> None:
    shortcut = startup_shortcut_path()
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if target.suffix.lower() == ".exe":
        tp = str(target)
        args = "--no-detach --hide-console"
    else:
        tp = str(pythonw if pythonw.exists() else sys.executable)
        args = f'"{target}" --no-detach --hide-console'
    ps = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('" + str(shortcut) + "');"
        + "$s.TargetPath='" + tp + "';"
        + "$s.Arguments='" + args + "';"
        + "$s.IconLocation='" + str(icon_path) + ",0';"
        + "$s.WindowStyle=7;$s.Save();"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=False)


def create_scheduled_task(target: Path, highest: bool) -> None:
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if target.suffix.lower() == ".exe":
        cmd = f'"{target}" --no-detach --hide-console'
    else:
        launcher = pythonw if pythonw.exists() else Path(sys.executable)
        cmd = f'"{launcher}" "{target}" --no-detach --hide-console'
    subprocess.run([
        "schtasks", "/Create", "/TN", APP_NAME, "/SC", "ONLOGON", "/TR", cmd,
        "/RL", "HIGHEST" if highest else "LIMITED", "/F"
    ], check=False, capture_output=True, text=True)


def install_mode(require_admin: bool) -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    ensure_default_icon(ICON_FILE)
    source = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve()
    target = APP_DIR / (f"{APP_NAME}.exe" if source.suffix.lower() == ".exe" else "monitor_limpeza_energia.py")
    if source != target:
        shutil.copy2(source, target)
    create_startup_shortcut(target, ICON_FILE)
    create_scheduled_task(target, highest=require_admin)
    print(f"Instalado em: {APP_DIR}")


def build_pyinstaller_command() -> str:
    return (
        "pyinstaller --onefile --noconsole --name DesempenhoMonitor "
        "--collect-submodules psutil --collect-binaries psutil "
        "--hidden-import _overlapped --hidden-import _asyncio "
        "monitor_limpeza_energia.py"
    )


def build_dependency_error_message() -> str:
    parts = []
    if ASYNCIO_IMPORT_ERROR is not None:
        parts.append("- asyncio/_overlapped ausente")
    if PSUTIL_IMPORT_ERROR is not None:
        parts.append("- psutil nativo (_psutil_windows) ausente")
    detail = "\n".join(parts) if parts else "- desconhecido"
    return (
        "Falha de dependências no executável.\n" + detail + "\n"
        "Recompile com:\n" + build_pyinstaller_command()
    )


def detach_to_background() -> None:
    if os.environ.get("BACKGROUND_DAEMON") == "1":
        return
    env = os.environ.copy()
    env["BACKGROUND_DAEMON"] = "1"
    cmd = [str(Path(sys.executable).resolve())] if getattr(sys, "frozen", False) else [str(Path(sys.executable).resolve()), str(Path(__file__).resolve())]
    cmd += ["--no-detach", "--hide-console"]
    subprocess.Popen(cmd, creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP, close_fds=True, env=env)
    raise SystemExit(0)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Windows Maintenance Agent")
    p.add_argument("--no-detach", action="store_true")
    p.add_argument("--hide-console", action="store_true")
    p.add_argument("--config", default="")
    p.add_argument("--install", action="store_true")
    p.add_argument("--install-admin", action="store_true")
    p.add_argument("--build-info", action="store_true")
    return p.parse_args()


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("Somente Windows")
    if ASYNCIO_IMPORT_ERROR is not None or PSUTIL_IMPORT_ERROR is not None:
        raise SystemExit(build_dependency_error_message())

    args = parse_args()

    if args.build_info:
        print(build_pyinstaller_command())
        return

    if args.install_admin:
        if not WinAPI.is_admin():
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, f'"{Path(__file__).resolve()}" --install-admin', None, 1)
            if rc <= 32:
                raise SystemExit("Falha ao elevar privilégios")
            return
        install_mode(require_admin=True)
        return

    if args.install:
        install_mode(require_admin=False)
        return

    lock = AgentFileLock(LOCK_FILE)
    try:
        lock.acquire()
    except Exception:
        raise SystemExit("Outra instância do agente já está em execução.")

    config_path = Path(args.config) if args.config else None
    cfg = load_config(config_path) if config_path else Config()

    if not args.no_detach:
        detach_to_background()

    try:
        asyncio.run(Agent(cfg, config_path=config_path, hide_console=args.hide_console).run())
    finally:
        lock.release()


if __name__ == "__main__":
    main()
