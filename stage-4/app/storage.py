"""Crash-safe generation-based Snapshot + CRC32-framed WAL persistence."""
from __future__ import annotations

import json
import os
import struct
import zlib
from typing import Any

from app.state import ServiceState
from app.validation import canonical_json, strict_parse_json_object

WAL_HEADER_STRUCT = struct.Struct(">II")
WAL_COMPACT_THRESHOLD_BYTES = 16 * 1024 * 1024  # 16 MiB


def _fsync_dir(path: str) -> None:
    dir_fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class Storage:
    """Durable local-disk storage surviving SIGKILL with atomic generation switches."""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        self.current_gen: int = 0
        self.wal_fd: int | None = None
        self.wal_size: int = 0

    def _current_path(self) -> str:
        return os.path.join(self.data_dir, "CURRENT")

    def _snapshot_path(self, gen: int) -> str:
        return os.path.join(self.data_dir, f"snapshot-{gen}.json")

    def _wal_path(self, gen: int) -> str:
        return os.path.join(self.data_dir, f"wal-{gen}.log")

    def open(self) -> ServiceState:
        """Open storage directory, initializing cold start or replaying warm start."""
        os.makedirs(self.data_dir, exist_ok=True)
        cur_path = self._current_path()

        if not os.path.exists(cur_path):
            state = ServiceState()
            self.write_snapshot_generation(state)
            return state

        with open(cur_path, "r", encoding="utf-8") as f:
            gen_text = f.read().strip()
        gen = int(gen_text)
        if gen <= 0:
            raise RuntimeError(f"invalid generation in CURRENT: {gen_text!r}")

        snap_path = self._snapshot_path(gen)
        with open(snap_path, "rb") as f:
            snap_bytes = f.read()
        state = ServiceState.from_state_dict(strict_parse_json_object(snap_bytes))

        wal_path = self._wal_path(gen)
        if not os.path.exists(wal_path):
            fd = os.open(wal_path, os.O_CREAT | os.O_RDWR, 0o644)
            os.fsync(fd)
            _fsync_dir(self.data_dir)
            self.current_gen = gen
            self.wal_fd = fd
            self.wal_size = 0
            self._cleanup_old_files(gen)
            return state

        last_valid_offset = 0
        needs_truncate = False
        with open(wal_path, "r+b") as wf:
            while True:
                header = wf.read(8)
                if len(header) == 0:
                    break
                if len(header) < 8:
                    needs_truncate = True
                    break
                payload_len, expected_crc = WAL_HEADER_STRUCT.unpack(header)
                if payload_len == 0:
                    needs_truncate = True
                    break
                payload = wf.read(payload_len)
                if len(payload) < payload_len:
                    needs_truncate = True
                    break
                actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
                if actual_crc != expected_crc:
                    needs_truncate = True
                    break
                try:
                    rec = json.loads(payload.decode("utf-8"))
                except Exception:
                    needs_truncate = True
                    break
                if not isinstance(rec, dict):
                    needs_truncate = True
                    break
                state.apply_wal_record(rec)
                last_valid_offset = wf.tell()

            if needs_truncate:
                wf.truncate(last_valid_offset)
                wf.flush()
                os.fsync(wf.fileno())

        fd = os.open(wal_path, os.O_RDWR | os.O_APPEND)
        os.lseek(fd, 0, os.SEEK_END)
        self.current_gen = gen
        self.wal_fd = fd
        self.wal_size = last_valid_offset
        self._cleanup_old_files(gen)
        return state

    def append_wal(self, record: dict[str, Any]) -> None:
        """Append one CRC32-framed WAL record and fsync before returning."""
        if self.wal_fd is None:
            raise RuntimeError("WAL file descriptor is not open")
        payload = canonical_json(record).encode("utf-8")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        frame = WAL_HEADER_STRUCT.pack(len(payload), crc) + payload

        view = memoryview(frame)
        written = 0
        total = len(frame)
        while written < total:
            n = os.write(self.wal_fd, view[written:])
            if n <= 0:
                raise OSError("short write to WAL")
            written += n
        os.fsync(self.wal_fd)
        self.wal_size += total

    def write_snapshot_generation(self, state: ServiceState) -> None:
        """Atomically persist a new snapshot + empty WAL generation and flip CURRENT."""
        new_gen = self.current_gen + 1
        snap_tmp = self._snapshot_path(new_gen) + ".tmp"
        snap_final = self._snapshot_path(new_gen)
        new_wal_path = self._wal_path(new_gen)
        cur_tmp = self._current_path() + ".tmp"
        cur_final = self._current_path()

        snap_bytes = canonical_json(state.to_state_dict()).encode("utf-8")
        with open(snap_tmp, "wb") as f:
            f.write(snap_bytes)
            f.flush()
            os.fsync(f.fileno())
        os.replace(snap_tmp, snap_final)

        new_wal_fd = os.open(
            new_wal_path, os.O_CREAT | os.O_TRUNC | os.O_RDWR | os.O_APPEND, 0o644
        )
        try:
            os.fsync(new_wal_fd)
            with open(cur_tmp, "wb") as f:
                f.write(f"{new_gen}\n".encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())
            os.replace(cur_tmp, cur_final)
            _fsync_dir(self.data_dir)
        except Exception:
            os.close(new_wal_fd)
            raise

        old_fd = self.wal_fd
        self.wal_fd = new_wal_fd
        self.current_gen = new_gen
        self.wal_size = 0
        if old_fd is not None:
            try:
                os.close(old_fd)
            except OSError:
                pass
        self._cleanup_old_files(new_gen)

    def maybe_compact(self, state: ServiceState) -> None:
        if self.wal_size >= WAL_COMPACT_THRESHOLD_BYTES:
            self.write_snapshot_generation(state)

    def _cleanup_old_files(self, keep_gen: int) -> None:
        keep_snap = f"snapshot-{keep_gen}.json"
        keep_wal = f"wal-{keep_gen}.log"
        try:
            entries = os.listdir(self.data_dir)
        except OSError:
            return
        for name in entries:
            if name in ("CURRENT", keep_snap, keep_wal):
                continue
            if (
                name.endswith(".tmp")
                or name.startswith("snapshot-")
                or name.startswith("wal-")
            ):
                try:
                    os.unlink(os.path.join(self.data_dir, name))
                except OSError:
                    pass

    def close(self) -> None:
        if self.wal_fd is not None:
            try:
                os.close(self.wal_fd)
            except OSError:
                pass
            self.wal_fd = None
