from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .errors import SampleBusy


def _owner_path(lock_path: Path) -> Path:
    return lock_path.with_name(f"{lock_path.name}.owner.json")


def _read_owner_detail(lock_path: Path, handle: BinaryIO) -> str:
    try:
        return _owner_path(lock_path).read_text(encoding="utf-8").strip()
    except (FileNotFoundError, OSError):
        pass
    try:
        handle.seek(1)
        return handle.read().decode("utf-8", "replace").strip()
    except OSError:
        return ""


def _write_owner_atomic(lock_path: Path, payload: str) -> None:
    owner_path = _owner_path(lock_path)
    temporary = owner_path.with_name(f".{owner_path.name}.{os.getpid()}.tmp")
    temporary.write_text(payload, encoding="utf-8")
    deadline = time.monotonic() + 2.0
    while True:
        try:
            os.replace(temporary, owner_path)
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                temporary.unlink(missing_ok=True)
                raise
            time.sleep(0.01)


@dataclass(slots=True)
class AssetLock:
    """Cross-process ownership for one shared IDB/worker asset."""

    path: Path
    handle: BinaryIO

    @classmethod
    def acquire(
        cls,
        asset_dir: Path,
        owner: dict[str, object],
        filename: str = "worker.lock",
        purpose: str = "shared IDB",
    ) -> AssetLock:
        asset_dir.mkdir(parents=True, exist_ok=True)
        path = asset_dir / filename
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
        handle = os.fdopen(fd, "r+b", buffering=0)
        try:
            if os.fstat(fd).st_size == 0:
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError) as exc:
            try:
                detail = _read_owner_detail(path, handle)
            finally:
                handle.close()
            raise SampleBusy(
                f"{purpose} is active in another scheduler: {detail or asset_dir}"
            ) from exc
        ownership = {"pid": os.getpid(), **owner}
        payload = json.dumps(ownership, ensure_ascii=False)
        handle.seek(1)
        handle.truncate()
        handle.write(payload.encode("utf-8"))
        _write_owner_atomic(path, payload)
        return cls(path, handle)

    @classmethod
    def inspect(cls, asset_dir: Path, filename: str = "worker.lock") -> dict[str, object]:
        """Inspect a lock without creating project state or changing its owner data."""
        path = asset_dir / filename
        if not path.is_file():
            return {"locked": False, "owner": None}
        handle = path.open("r+b", buffering=0)
        fd = handle.fileno()
        locked = False
        try:
            # Read diagnostic ownership before probing the locked byte.  On
            # Windows a failed msvcrt.locking call can leave subsequent reads on
            # that handle failing with ERROR_LOCK_VIOLATION even when they start
            # beyond byte zero.
            detail = _read_owner_detail(path, handle)
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError:
                    locked = True
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except (OSError, BlockingIOError):
                    locked = True
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            if locked and not detail:
                try:
                    detail = _owner_path(path).read_text(encoding="utf-8").strip()
                except (FileNotFoundError, OSError):
                    pass
            try:
                owner = json.loads(detail) if detail else None
            except json.JSONDecodeError:
                owner = {"detail": detail}
            return {"locked": locked, "owner": owner if locked else None}
        finally:
            handle.close()

    def release(self) -> None:
        if self.handle.closed:
            return
        try:
            fd = self.handle.fileno()
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                try:
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    # Closing the Windows handle releases any remaining byte-range lock.
                    pass
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            self.handle.close()
