"""Cross-platform path resolution, file locking, and single-instance guards."""

from xcsoa_runtime.platform.file_lock_compat import (
    acquire_file_lock,
    exclusive_file_lock,
    release_file_lock,
)
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
from xcsoa_runtime.platform.single_instance_lock import (
    FEISHU_SINGLE_DEVICE_NOTICE,
    SingleInstanceLock,
    SingleInstanceLockError,
)

__all__ = [
    "FEISHU_SINGLE_DEVICE_NOTICE",
    "SingleInstanceLock",
    "SingleInstanceLockError",
    "XuanwuPlatformPaths",
    "acquire_file_lock",
    "exclusive_file_lock",
    "release_file_lock",
]
