from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ida_assistant.asset_lock import AssetLock
from ida_assistant.errors import SampleBusy


class AssetLockTests(unittest.TestCase):
    def test_reacquired_existing_lock_locks_byte_zero_and_contends_cleanly(self) -> None:
        repo_root = str(Path(__file__).resolve().parents[1])
        with TemporaryDirectory() as folder:
            lock_dir = Path(folder)

            # Generation 1 creates the lock file with ownership bytes.
            first = AssetLock.acquire(lock_dir, {"kind": "analysis_job", "gen": 1}, filename="slot-0.lock")
            first.release()

            # Generation 2 re-acquires the non-empty lock file in a separate process.
            with subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys; from pathlib import Path; "
                        f"sys.path.insert(0, {repo_root!r}); "
                        "from ida_assistant.asset_lock import AssetLock; "
                        "lock = AssetLock.acquire(Path(sys.argv[1]), {'kind': 'analysis_job', 'gen': 2}, filename='slot-0.lock'); "
                        "print('LOCKED', flush=True); "
                        "sys.stdin.readline(); "
                        "lock.release()"
                    ),
                    folder,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as holder:
                try:
                    assert holder.stdout is not None
                    assert holder.stdin is not None
                    line = holder.stdout.readline().strip()
                    if line != "LOCKED":
                        self.fail(
                            f"unexpected child output {line!r}, stderr={holder.stderr.read() if holder.stderr else ''}"
                        )

                    inspected = AssetLock.inspect(lock_dir, filename="slot-0.lock")
                    self.assertTrue(inspected["locked"])
                    self.assertEqual(inspected["owner"]["gen"], 2)

                    with self.assertRaises(SampleBusy):
                        AssetLock.acquire(
                            lock_dir, {"kind": "analysis_job", "gen": 3}, filename="slot-0.lock"
                        )
                finally:
                    if holder.stdin:
                        holder.stdin.write("\n")
                        holder.stdin.flush()
                    holder.wait(timeout=10)

            after = AssetLock.inspect(lock_dir, filename="slot-0.lock")
            self.assertFalse(after["locked"])
