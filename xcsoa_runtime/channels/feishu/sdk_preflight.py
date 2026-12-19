"""W9: SDK dependency qualification for the Feishu Host (read-only).

Why this exists
---------------
The M4 Host product imports ``lark_channel`` — an internal SDK *site* layout
(``event/dispatcher_handler.py`` and ``core/model/raw_request.py``), not the
PyPI package ``lark_oapi``. Installing ``lark-oapi`` therefore cannot clear the
fifteen import ERRORs; a Host-owned site must be supplied and pinned.

This module only *reports*. It never installs, never touches PYTHONPATH, never
downloads and never imports the SDK eagerly, so it is safe to call from a
degraded Host that is running the synthetic dispatcher.

Contract
--------
* ``probe()`` classifies the running interpreter into exactly one status.
* ``declare_install_plan()`` validates an Owner-supplied plan (absolute site,
  version, sha256, license, security review, approver) and refuses everything
  else. A valid plan is still inert: it changes no interpreter state.
* No status other than ``SDK_READY`` may be reported as a real Host.
"""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence

SDK_READY = "SDK_READY"
SDK_PARTIAL = "SDK_PARTIAL"
SDK_NOT_AVAILABLE = "SDK_NOT_AVAILABLE"
SDK_WRONG_PACKAGE_PRESENT = "SDK_WRONG_PACKAGE_PRESENT"

DEGRADED_SYNTHETIC_ONLY = "HOST_WIRED_SYNTHETIC_ONLY"
DEGRADED_NONE = "NONE"

PRODUCT_SDK_MODULE = "lark_channel"

#: module -> symbols the product (or its Host tests) actually import.
PRODUCT_SDK_SYMBOLS: Mapping[str, tuple] = {
    "lark_channel": ("EventDispatcherHandler",),
    "lark_channel.core.model.raw_request": ("RawRequest",),
    "lark_channel.api.im.v1": ("P2ImMessageReceiveV1",),
}

#: PyPI package that is *not* what this product imports. Never install it as a
#: substitute; the import path and module layout differ.
ALTERNATE_PACKAGE = "lark_oapi"

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.\-+]+)?$")


class SdkPreflightError(ValueError):
    pass


@dataclass(frozen=True)
class ModuleFact:
    module: str
    present: bool
    origin: Optional[str]
    file_sha256: Optional[str]
    version: Optional[str]
    missing_symbols: tuple = ()

    def to_dict(self) -> dict:
        return {"module": self.module, "present": self.present,
                "origin": self.origin, "file_sha256": self.file_sha256,
                "version": self.version,
                "missing_symbols": list(self.missing_symbols)}


@dataclass(frozen=True)
class SdkReport:
    status: str
    interpreter: str
    python_version: str
    modules: tuple
    alternate_package: ModuleFact
    degraded_mode: str
    detail: str = ""

    @property
    def real_host_available(self) -> bool:
        return self.status == SDK_READY

    def to_dict(self) -> dict:
        return {"status": self.status, "interpreter": self.interpreter,
                "python_version": self.python_version,
                "modules": [m.to_dict() for m in self.modules],
                "alternate_package": self.alternate_package.to_dict(),
                "degraded_mode": self.degraded_mode, "detail": self.detail,
                "real_host_available": self.real_host_available}


def _file_digest(origin: Optional[str]) -> Optional[str]:
    if not origin:
        return None
    path = Path(origin)
    try:
        if not path.is_file():
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _module_version(module: str) -> Optional[str]:
    try:
        from importlib.metadata import PackageNotFoundError, version
    except Exception:                                    # pragma: no cover
        return None
    for candidate in (module, module.split(".")[0]):
        try:
            return version(candidate)
        except PackageNotFoundError:
            continue
        except Exception:
            return None
    return None


def _symbol_probe(module: str, symbols: Sequence[str]) -> tuple:
    """Import only to check attributes; callers may disable this."""
    try:
        imported = importlib.import_module(module)
    except Exception:
        return tuple(symbols)
    return tuple(name for name in symbols if not hasattr(imported, name))


def probe(*, finder: Optional[Callable[[str], object]] = None,
          symbol_probe: Optional[Callable[[str, Sequence[str]], tuple]] = None,
          digest: bool = True) -> SdkReport:
    """Classify the *running* interpreter. Inert: no install, no import side effect."""
    import sys

    find = finder or importlib.util.find_spec
    lookup_symbols = symbol_probe or (lambda module, names: ())
    facts = []
    for module, symbols in PRODUCT_SDK_SYMBOLS.items():
        try:
            spec = find(module)
        except Exception:
            spec = None
        if spec is None:
            facts.append(ModuleFact(module, False, None, None, None, tuple(symbols)))
            continue
        origin = getattr(spec, "origin", None)
        missing = tuple(lookup_symbols(module, symbols))
        facts.append(ModuleFact(module, True, origin,
                                _file_digest(origin) if digest else None,
                                _module_version(module), missing))

    try:
        alternate_spec = find(ALTERNATE_PACKAGE)
    except Exception:
        alternate_spec = None
    alternate = ModuleFact(
        ALTERNATE_PACKAGE, alternate_spec is not None,
        getattr(alternate_spec, "origin", None) if alternate_spec else None,
        _file_digest(getattr(alternate_spec, "origin", None)) if (alternate_spec and digest) else None,
        _module_version(ALTERNATE_PACKAGE) if alternate_spec else None)

    present = [f for f in facts if f.present]
    incomplete = [f for f in facts if not f.present or f.missing_symbols]
    if not present:
        status = (SDK_WRONG_PACKAGE_PRESENT if alternate.present
                  else SDK_NOT_AVAILABLE)
        detail = ("lark_oapi is installed but the product imports lark_channel; "
                  "a Host-owned SDK site is still required."
                  if alternate.present else
                  "No Feishu SDK on this interpreter; real Host is NOT_RUN.")
    elif incomplete:
        status, detail = SDK_PARTIAL, "Some required modules or symbols are missing."
    else:
        status, detail = SDK_READY, "All product-required modules and symbols resolve."

    return SdkReport(
        status=status, interpreter=sys.executable,
        python_version=sys.version.split()[0], modules=tuple(facts),
        alternate_package=alternate,
        degraded_mode=(DEGRADED_NONE if status == SDK_READY
                       else DEGRADED_SYNTHETIC_ONLY),
        detail=detail)


@dataclass(frozen=True)
class InstallPlan:
    """An Owner-supplied plan. Holding one of these changes nothing by itself."""
    site_path: str
    version: str
    sha256: str
    license_id: str
    security_review_ref: str
    approved_by: str
    module: str = PRODUCT_SDK_MODULE
    expected_layout: tuple = field(default=(
        "lark_channel/__init__.py",
        "lark_channel/event/dispatcher_handler.py",
        "lark_channel/core/model/raw_request.py",
    ))

    @property
    def pythonpath_entry(self) -> str:
        return self.site_path

    @property
    def activation(self) -> str:
        return "PYTHONPATH_ENTRY_REQUIRES_HOST_OWNER_APPROVAL"

    def to_dict(self) -> dict:
        return {"module": self.module, "site_path": self.site_path,
                "version": self.version, "sha256": self.sha256,
                "license_id": self.license_id,
                "security_review_ref": self.security_review_ref,
                "approved_by": self.approved_by,
                "expected_layout": list(self.expected_layout),
                "pythonpath_entry": self.pythonpath_entry,
                "activation": self.activation,
                "applied": False}


def declare_install_plan(*, site_path: str, version: str, sha256: str,
                         license_id: str, security_review_ref: str,
                         approved_by: str,
                         module: str = PRODUCT_SDK_MODULE) -> InstallPlan:
    """Validate an Owner plan. Never installs; never mutates ``sys.path``."""
    if type(site_path) is not str or not site_path:
        raise SdkPreflightError("SDK_SITE_PATH_REQUIRED")
    if not os.path.isabs(site_path):
        raise SdkPreflightError("SDK_SITE_PATH_MUST_BE_ABSOLUTE")
    if Path(site_path) != Path(os.path.normpath(site_path)):
        raise SdkPreflightError("SDK_SITE_PATH_NOT_NORMALISED")
    for value, code in ((version, "SDK_VERSION_REQUIRED"),
                        (license_id, "SDK_LICENSE_REQUIRED"),
                        (security_review_ref, "SDK_SECURITY_REVIEW_REQUIRED"),
                        (approved_by, "SDK_APPROVER_REQUIRED")):
        if type(value) is not str or not value.strip():
            raise SdkPreflightError(code)
    if _VERSION.match(version) is None:
        raise SdkPreflightError("SDK_VERSION_NOT_PINNED")
    if type(sha256) is not str or _SHA256.match(sha256.lower()) is None:
        raise SdkPreflightError("SDK_SHA256_REQUIRED")
    if module != PRODUCT_SDK_MODULE:
        raise SdkPreflightError("SDK_MODULE_MISMATCH")
    return InstallPlan(site_path=site_path, version=version, sha256=sha256.lower(),
                       license_id=license_id, security_review_ref=security_review_ref,
                       approved_by=approved_by, module=module)


def plan_readiness(plan: InstallPlan, report: SdkReport) -> dict:
    """Report whether the plan is still needed and whether the site looks right."""
    problems = []
    if not isinstance(plan, InstallPlan):
        raise SdkPreflightError("SDK_INSTALL_PLAN_REQUIRED")
    root = Path(plan.site_path)
    if not root.is_dir():
        problems.append("SDK_SITE_PATH_MISSING")
    for relative in plan.expected_layout:
        if not (root / relative).is_file():
            problems.append(f"SDK_LAYOUT_MISSING:{relative}")
    return {"report_status": report.status,
            "plan_still_needed": not report.real_host_available,
            "site_present": root.is_dir(), "problems": problems,
            "safe_to_publish_as_real_host": False,
            "note": ("A verified plan alone never upgrades the Host status; "
                     "the 15 lark_channel ERRORs must first move to real "
                     "assertions on an approved interpreter.")}
