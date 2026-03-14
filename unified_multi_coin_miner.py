#!/usr/bin/env python3
"""
HPC multi-target hash pipeline (10 logical modules, integrated).

This script is a low-level orchestration scaffold focused on throughput experiments:
- ctypes-backed SHA-256 backend (OpenSSL/libcrypto) instead of hashlib.
- optional coincurve batch public-key derivation.
- mmap Bloom filter for O(1) checks.
- multiprocessing.shared_memory data plane (zero-pickle hot path).
- optional CuPy RawKernel for in-GPU 256-bit comparisons.
- CPU affinity / process priority helpers.

Designed for lawful benchmarking and systems engineering experiments.

Safety:
- This benchmark must not be used for key theft, wallet hunting, or unauthorized targeting.
- It intentionally provides synthetic targets/work items for performance testing only.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import ctypes.util
import mmap
import multiprocessing as mp
import os
import queue
import signal
import sys
import time
from dataclasses import dataclass
from multiprocessing import shared_memory
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

try:
    import cupy as cp  # type: ignore
except Exception:
    cp = None

try:
    from coincurve import Context, PrivateKey  # type: ignore
except Exception:
    Context = None
    PrivateKey = None


try:
    import numba as nb  # type: ignore
    import numpy as np  # type: ignore
except Exception:
    nb = None
    np = None

# ==============================
# [1/10] Constants and data model
# ==============================
MAX_TARGETS = 10
HASH_SIZE = 32
PUB_SIZE = 33
NONCE_SIZE = 4
MAX_BATCH = 8192


@dataclass(frozen=True, slots=True)
class TargetConfig:
    name: str
    difficulty: float
    source: str


@dataclass(slots=True)
class WorkItem:
    target_name: str
    work_id: str
    prefix: bytes


# ==============================
# [2/10] ctypes SHA-256 backend (no hashlib)
# ==============================
class CtypesSHA256:
    def __init__(self) -> None:
        lib = ctypes.util.find_library("crypto")
        if not lib:
            raise RuntimeError("libcrypto não encontrada para backend SHA-256 via ctypes")

        self._crypto = ctypes.CDLL(lib)
        self._sha256 = self._crypto.SHA256
        self._sha256.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        self._sha256.restype = ctypes.c_void_p

    def digest(self, payload: bytes) -> bytes:
        out = (ctypes.c_ubyte * HASH_SIZE)()
        ptr_in = ctypes.c_char_p(payload)
        self._sha256(ptr_in, len(payload), ctypes.byref(out))
        return bytes(out)


# ==============================
# [3/10] Difficulty->target and target loading
# ==============================
def diff_to_target(diff: float) -> bytes:
    if diff <= 0:
        raise ValueError("difficulty must be > 0")
    max_target = (1 << 256) - 1
    t = int(max_target / diff)
    if t < 1:
        t = 1
    if t > max_target:
        t = max_target
    return t.to_bytes(HASH_SIZE, "big", signed=False)


def load_targets() -> List[TargetConfig]:
    targets = [
        TargetConfig("T0", 0.4, "sim://t0"),
        TargetConfig("T1", 0.7, "sim://t1"),
        TargetConfig("T2", 1.0, "sim://t2"),
        TargetConfig("T3", 1.4, "sim://t3"),
        TargetConfig("T4", 1.9, "sim://t4"),
        TargetConfig("T5", 2.5, "sim://t5"),
        TargetConfig("T6", 3.2, "sim://t6"),
        TargetConfig("T7", 3.9, "sim://t7"),
        TargetConfig("T8", 4.6, "sim://t8"),
        TargetConfig("T9", 5.4, "sim://t9"),
    ]
    return sorted(targets[:MAX_TARGETS], key=lambda t: t.difficulty)


# ==============================
# [4/10] Memory-mapped static bloom filter
# ==============================
class MMapBloomFilter:
    def __init__(self, path: str = "targets.bloom", bytes_size: int = 1 << 20) -> None:
        self.path = Path(path)
        if not self.path.exists():
            with self.path.open("wb") as f:
                f.write(os.urandom(bytes_size))

        self._fh = self.path.open("rb")
        self.mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
        self.bit_count = len(self.mm) * 8

    def _test(self, bit: int) -> bool:
        byte_idx, bit_idx = divmod(bit, 8)
        return (self.mm[byte_idx] & (1 << bit_idx)) != 0

    def check(self, payload20: bytes) -> bool:
        h1 = int.from_bytes(payload20[:4], "big") % self.bit_count
        h2 = int.from_bytes(payload20[4:8], "big") % self.bit_count
        return self._test(h1) and self._test(h2)

    def close(self) -> None:
        self.mm.close()
        self._fh.close()


# ==============================
# [5/10] Key engine with coincurve batch contexts
# ==============================
class CoincurveBatchEngine:
    def __init__(self, ctx_count: int = 4) -> None:
        self.enabled = PrivateKey is not None and Context is not None
        self._ctxs = [Context() for _ in range(ctx_count)] if self.enabled else []
        self._ctx_idx = 0

    def _next_ctx(self):
        ctx = self._ctxs[self._ctx_idx]
        self._ctx_idx = (self._ctx_idx + 1) % len(self._ctxs)
        return ctx

    def batch_pubkeys(self, secrets: Sequence[bytes]) -> List[bytes]:
        if not self.enabled:
            # low-level fallback for environments without coincurve
            return [b"\x02" + s[:32] for s in secrets]

        out: List[bytes] = []
        for s in secrets:
            pk = PrivateKey(s, context=self._next_ctx())
            out.append(pk.public_key.format(compressed=True))
        return out


# ==============================
# [6/10] Shared-memory transport plane
# ==============================
@dataclass(slots=True)
class SharedPlane:
    secret_name: str
    pub_name: str
    count_name: str
    max_batch: int

    @staticmethod
    def create(max_batch: int = MAX_BATCH) -> "SharedPlane":
        shm_secret = shared_memory.SharedMemory(create=True, size=max_batch * HASH_SIZE)
        shm_pub = shared_memory.SharedMemory(create=True, size=max_batch * PUB_SIZE)
        shm_count = shared_memory.SharedMemory(create=True, size=8)
        return SharedPlane(shm_secret.name, shm_pub.name, shm_count.name, max_batch)


def write_batch_to_plane(plane: SharedPlane, secrets: Sequence[bytes], pubs: Sequence[bytes]) -> None:
    shm_secret = shared_memory.SharedMemory(name=plane.secret_name)
    shm_pub = shared_memory.SharedMemory(name=plane.pub_name)
    shm_count = shared_memory.SharedMemory(name=plane.count_name)
    try:
        n = min(len(secrets), len(pubs), plane.max_batch)
        for i in range(n):
            s_off = i * HASH_SIZE
            p_off = i * PUB_SIZE
            shm_secret.buf[s_off : s_off + HASH_SIZE] = secrets[i][:HASH_SIZE]
            shm_pub.buf[p_off : p_off + PUB_SIZE] = pubs[i][:PUB_SIZE]
        shm_count.buf[:8] = int(n).to_bytes(8, "little")
    finally:
        shm_secret.close()
        shm_pub.close()
        shm_count.close()


def read_batch_from_plane(plane: SharedPlane) -> Tuple[List[bytes], List[bytes]]:
    shm_secret = shared_memory.SharedMemory(name=plane.secret_name)
    shm_pub = shared_memory.SharedMemory(name=plane.pub_name)
    shm_count = shared_memory.SharedMemory(name=plane.count_name)
    try:
        n = int.from_bytes(bytes(shm_count.buf[:8]), "little")
        secrets: List[bytes] = []
        pubs: List[bytes] = []
        for i in range(n):
            s_off = i * HASH_SIZE
            p_off = i * PUB_SIZE
            secrets.append(bytes(shm_secret.buf[s_off : s_off + HASH_SIZE]))
            pubs.append(bytes(shm_pub.buf[p_off : p_off + PUB_SIZE]))
        return secrets, pubs
    finally:
        shm_secret.close()
        shm_pub.close()
        shm_count.close()



# ==============================
# [7/10] CPU SIMD-like comparator (Numba)
# ==============================
class CPUComparator:
    def __init__(self) -> None:
        self.enabled = nb is not None and np is not None

    def compare(self, digests: Sequence[bytes], targets: Sequence[bytes]) -> List[bool]:
        if len(digests) != len(targets):
            raise ValueError("digests/targets mismatch")
        if not digests:
            return []

        if self.enabled:
            try:
                d = np.frombuffer(b"".join(digests), dtype=np.uint8).reshape(len(digests), HASH_SIZE)
                t = np.frombuffer(b"".join(targets), dtype=np.uint8).reshape(len(targets), HASH_SIZE)
                out = _numba_cmp256(d, t)
                return [bool(x) for x in out]
            except Exception:
                pass

        return [d <= t for d, t in zip(digests, targets)]


if nb is not None and np is not None:
    @nb.njit(nogil=True, parallel=True, fastmath=True)
    def _numba_cmp256(d_arr, t_arr):
        n = d_arr.shape[0]
        out = np.zeros(n, dtype=np.uint8)
        for i in nb.prange(n):
            less = 0
            greater = 0
            for k in range(32):
                a = d_arr[i, k]
                b = t_arr[i, k]
                if less == 0 and greater == 0:
                    if a < b:
                        less = 1
                    elif a > b:
                        greater = 1
            out[i] = 1 if (less == 1 or (less == 0 and greater == 0)) else 0
        return out


# ==============================
# [8/10] GPU comparator (RawKernel) with CPU fallback
# ==============================
class GPUComparator:
    def __init__(self) -> None:
        self.gpu_enabled = cp is not None
        self.kernel = None
        if self.gpu_enabled:
            try:
                code = r'''
                extern "C" __global__
                void cmp256(const unsigned char* d,
                            const unsigned char* t,
                            int* out,
                            int n) {
                    int i = blockDim.x * blockIdx.x + threadIdx.x;
                    if (i >= n) return;
                    const unsigned char* dh = &d[i * 32];
                    const unsigned char* th = &t[i * 32];
                    int less = 0;
                    int greater = 0;
                    #pragma unroll
                    for (int k = 0; k < 32; k++) {
                        unsigned char a = dh[k];
                        unsigned char b = th[k];
                        if (!less && !greater) {
                            if (a < b) less = 1;
                            else if (a > b) greater = 1;
                        }
                    }
                    out[i] = (less || (!less && !greater)) ? 1 : 0;
                }
                '''
                mod = cp.RawModule(code=code)
                self.kernel = mod.get_function("cmp256")
            except Exception:
                self.gpu_enabled = False

    def compare(self, digests: Sequence[bytes], targets: Sequence[bytes]) -> List[bool]:
        if len(digests) != len(targets):
            raise ValueError("digests/targets mismatch")
        if not digests:
            return []

        if self.gpu_enabled and self.kernel is not None:
            try:
                return self._gpu_compare(digests, targets)
            except Exception:
                self.gpu_enabled = False

        return [d <= t for d, t in zip(digests, targets)]

    def _gpu_compare(self, digests: Sequence[bytes], targets: Sequence[bytes]) -> List[bool]:
        n = len(digests)
        d_arr = cp.asarray([list(d) for d in digests], dtype=cp.uint8).reshape(n * HASH_SIZE)
        t_arr = cp.asarray([list(t) for t in targets], dtype=cp.uint8).reshape(n * HASH_SIZE)
        out = cp.zeros((n,), dtype=cp.int32)
        threads = 256
        blocks = (n + threads - 1) // threads
        self.kernel((blocks,), (threads,), (d_arr, t_arr, out, n))
        return [bool(v) for v in cp.asnumpy(out)]


# ==============================
# [9/10] Hardware optimization helpers
# ==============================
def set_process_optimizations(cpu_core: Optional[int]) -> None:
    try:
        if cpu_core is not None:
            os.sched_setaffinity(0, {cpu_core})
    except Exception:
        pass

    try:
        os.nice(-10)
    except Exception:
        pass


# ==============================
# Async source multiplexer (support)
# ==============================
def nonce_iterator(start: int = 0) -> Iterable[bytes]:
    n = start
    while True:
        yield n.to_bytes(NONCE_SIZE, "big")
        n = (n + 1) & 0xFFFFFFFF


async def listen_source(target: TargetConfig, q: asyncio.Queue, stop_evt: asyncio.Event, sha: CtypesSHA256):
    i = 0
    while not stop_evt.is_set():
        prefix = sha.digest(f"{target.name}:{i}".encode())
        await q.put(WorkItem(target_name=target.name, work_id=f"{target.name}-{i}", prefix=prefix))
        i += 1
        await asyncio.sleep(0.2)


async def source_mux(targets: Sequence[TargetConfig], out_q: mp.Queue, stop_flag):
    sha = CtypesSHA256()
    q: asyncio.Queue = asyncio.Queue(maxsize=1024)
    stop_evt = asyncio.Event()

    async def forwarder():
        while not stop_evt.is_set():
            item = await q.get()
            try:
                out_q.put_nowait(item)
            except queue.Full:
                pass

    tasks = [asyncio.create_task(listen_source(t, q, stop_evt, sha)) for t in targets]
    tasks.append(asyncio.create_task(forwarder()))

    while not stop_flag.value:
        await asyncio.sleep(0.2)

    stop_evt.set()
    await asyncio.gather(*tasks, return_exceptions=True)


# ==============================
# [10/10] Orchestrator workers and runtime
# ==============================
def keygen_worker(plane: SharedPlane, trigger_q: mp.Queue, state, stop_flag, cpu_core: Optional[int]) -> None:
    set_process_optimizations(cpu_core)
    engine = CoincurveBatchEngine()
    while not stop_flag.value:
        batch = int(state.get("batch_size", 1024))
        secrets = [os.urandom(32) for _ in range(batch)]
        pubs = engine.batch_pubkeys(secrets)
        write_batch_to_plane(plane, secrets, pubs)
        try:
            trigger_q.put_nowait(batch)
        except queue.Full:
            pass


def validator_worker(
    plane: SharedPlane,
    trigger_q: mp.Queue,
    work_q: mp.Queue,
    state,
    stop_flag,
    cpu_core: Optional[int],
) -> None:
    set_process_optimizations(cpu_core)
    sha = CtypesSHA256()
    bloom = MMapBloomFilter()
    cpu_cmp = CPUComparator()
    gpu = GPUComparator()
    nonces = nonce_iterator()

    latest: Dict[str, WorkItem] = {}
    targets = load_targets()
    target_map = {t.name: diff_to_target(t.difficulty) for t in targets}

    try:
        while not stop_flag.value:
            try:
                while True:
                    item = work_q.get_nowait()
                    latest[item.target_name] = item
            except queue.Empty:
                pass

            try:
                _ = trigger_q.get(timeout=0.2)
            except queue.Empty:
                continue

            _, pubs = read_batch_from_plane(plane)
            digests: List[bytes] = []
            threshold: List[bytes] = []

            for pub in pubs:
                h1 = sha.digest(pub)
                h20 = h1[:20]
                if not bloom.check(h20):
                    continue

                nonce = next(nonces)
                for target in targets:
                    item = latest.get(target.name)
                    if item is None:
                        continue
                    d = sha.digest(item.prefix + pub + nonce)
                    digests.append(d)
                    threshold.append(target_map[target.name])

            flags = gpu.compare(digests, threshold)
            mode = "gpu" if gpu.gpu_enabled else "cpu"
            if mode == "cpu":
                flags = cpu_cmp.compare(digests, threshold)
                mode = "cpu-numba" if cpu_cmp.enabled else "cpu"

            hits = sum(1 for f in flags if f)
            state["last_candidates"] = len(flags)
            state["last_hits"] = hits
            state["mode"] = mode
    finally:
        bloom.close()


def telemetry_worker(state, stop_flag, cpu_core: Optional[int]) -> None:
    set_process_optimizations(cpu_core)
    temp = 60.0
    while not stop_flag.value:
        temp += -1.2 if temp > 74 else 1.0
        temp = max(52.0, min(84.0, temp))
        batch = int(state.get("batch_size", 1024))
        if temp > 75:
            batch = max(128, int(batch * 0.85))
        elif temp < 62:
            batch = min(MAX_BATCH, int(batch * 1.06))
        state["temp"] = round(temp, 2)
        state["batch_size"] = batch
        time.sleep(1.0)


def run(runtime_s: int, base_core: int) -> None:
    targets = load_targets()
    plane = SharedPlane.create(MAX_BATCH)
    manager = mp.Manager()
    state = manager.dict(batch_size=1024, temp=0.0, last_candidates=0, last_hits=0, mode="cpu")
    stop_flag = mp.Value("b", False)

    trigger_q: mp.Queue = mp.Queue(maxsize=8)
    work_q: mp.Queue = mp.Queue(maxsize=2048)

    procs = [
        mp.Process(target=keygen_worker, args=(plane, trigger_q, state, stop_flag, base_core), daemon=True),
        mp.Process(target=validator_worker, args=(plane, trigger_q, work_q, state, stop_flag, base_core + 1), daemon=True),
        mp.Process(target=telemetry_worker, args=(state, stop_flag, base_core + 2), daemon=True),
    ]
    for p in procs:
        p.start()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    net_task = loop.create_task(source_mux(targets, work_q, stop_flag))

    def shutdown(*_):
        stop_flag.value = True

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    start = time.time()
    try:
        while time.time() - start < runtime_s and not stop_flag.value:
            loop.run_until_complete(asyncio.sleep(1.0))
            print(
                f"[STAT] mode={state.get('mode')} batch={state.get('batch_size')} "
                f"temp={state.get('temp')} candidates={state.get('last_candidates')} hits={state.get('last_hits')}"
            )
    finally:
        stop_flag.value = True
        loop.run_until_complete(asyncio.sleep(0.4))
        net_task.cancel()
        try:
            loop.run_until_complete(net_task)
        except BaseException:
            pass
        loop.close()

        for p in procs:
            p.join(timeout=1.0)

        # shared memory cleanup
        for name in (plane.secret_name, plane.pub_name, plane.count_name):
            shm = shared_memory.SharedMemory(name=name)
            shm.close()
            shm.unlink()


def parse_args(argv: Optional[List[str]] = None):
    ap = argparse.ArgumentParser(description="HPC multi-target hash pipeline")
    ap.add_argument("--runtime", type=int, default=6)
    ap.add_argument("--base-core", type=int, default=0)
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    run(args.runtime, args.base_core)
    return 0


if __name__ == "__main__":
    sys.exit(main())
