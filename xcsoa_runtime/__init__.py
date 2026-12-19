"""M02 isolated runtime. Activates stateless legacy module aliases without service activation."""

from xcsoa_runtime._legacy_imports import install_legacy_imports

install_legacy_imports()
