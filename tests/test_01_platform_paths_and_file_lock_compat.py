"""Contract Test 01: Cross-platform paths, file_lock_compat, and SingleInstanceLock."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, exclusive_file_lock, release_file_lock
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
from xcsoa_runtime.platform.single_instance_lock import (
    FEISHU_SINGLE_DEVICE_NOTICE,
    SingleInstanceLock,
    SingleInstanceLockError,
)


class TestPlatformPathsAndLocks(unittest.TestCase):
    def test_platform_path_mapping_and_override(self) -> None:
        fake_home = Path("/tmp/xuanwu-fake-home")
        mac = XuanwuPlatformPaths(edition="personal_solo", platform_name="darwin", env={}, home_dir=fake_home)
        win = XuanwuPlatformPaths(
            edition="personal_solo",
            platform_name="win32",
            env={"LOCALAPPDATA": "/tmp/xuanwu-win-local"},
            home_dir=fake_home,
        )
        lin = XuanwuPlatformPaths(
            edition="personal_solo",
            platform_name="linux",
            env={"XDG_DATA_HOME": "/tmp/xuanwu-xdg"},
            home_dir=fake_home,
        )
        ovr = XuanwuPlatformPaths(
            edition="personal_solo",
            platform_name="darwin",
            env={"XUANWU_DATA_DIR": "/tmp/xuanwu-override"},
            home_dir=fake_home,
        )
        self.assertEqual(mac.data_root(), fake_home / "Library" / "Application Support" / "XuanwuAI-Personal")
        self.assertEqual(win.data_root(), Path("/tmp/xuanwu-win-local/XuanwuAI-Personal"))
        self.assertEqual(lin.data_root(), Path("/tmp/xuanwu-xdg/xuanwu-ai-personal"))
        self.assertEqual(ovr.data_root(), Path("/tmp/xuanwu-override"))
        self.assertTrue(str(win.bundled_python_path()).endswith("python.exe"))
        self.assertTrue(str(mac.bundled_python_path()).endswith("python3"))

    def test_exclusive_file_lock_blocks_second_holder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_file = Path(td) / "test.lock"
            with exclusive_file_lock(lock_file):
                fd2 = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    with self.assertRaises(BlockingIOError):
                        acquire_file_lock(fd2, non_blocking=True)
                finally:
                    os.close(fd2)
            fd3 = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                acquire_file_lock(fd3, non_blocking=True)
                release_file_lock(fd3)
            finally:
                os.close(fd3)

    def test_single_instance_and_feishu_app_id_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            locks_dir = Path(td) / "locks"
            lk1 = SingleInstanceLock(locks_dir, feishu_app_id="cli_test_fixture_01")
            info = lk1.acquire()
            self.assertTrue(info["ok"])
            self.assertEqual(info["notice"], FEISHU_SINGLE_DEVICE_NOTICE)
            try:
                lk2 = SingleInstanceLock(locks_dir, feishu_app_id="cli_test_fixture_01")
                with self.assertRaises(SingleInstanceLockError) as ctx:
                    lk2.acquire()
                self.assertEqual(ctx.exception.code, "INSTANCE_ALREADY_RUNNING")
            finally:
                lk1.release()
            lk3 = SingleInstanceLock(locks_dir, feishu_app_id="cli_test_fixture_01")
            with lk3:
                self.assertTrue(lk3.instance_lock_path().is_file())
                self.assertIsNotNone(lk3.app_id_lock_path())


if __name__ == "__main__":
    unittest.main()
