"""Import-only compatibility for historical module names.

A temporary alias module is replaced in sys.modules by the canonical module.
The canonical object is never passed to module_from_spec: its name, loader,
package and spec retain their canonical identity, including during reload.
Relative symlinks preserve historical file reads without copying implementation.
"""
import importlib
import importlib.abc
import importlib.util
import sys

from ._module_aliases import MODULE_ALIASES


class _AliasLoader(importlib.abc.InspectLoader):
    def __init__(self, alias, target, target_spec):
        self.alias = alias
        self.target = target
        self.target_spec = target_spec

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        sys.modules[self.alias] = importlib.import_module(self.target)

    def get_filename(self, fullname):
        return self.target_spec.origin

    def get_source(self, fullname):
        return self.target_spec.loader.get_source(self.target)

    def get_code(self, fullname):
        # runpy/python -m executes the same implementation, with canonical __file__.
        return self.target_spec.loader.get_code(self.target)

    def is_package(self, fullname):
        return False


class _NamespaceAliasLoader(importlib.abc.Loader):
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        module.__path__ = []


_ALIAS_NAMESPACE_PREFIXES = frozenset(
    ".".join(parts[:i])
    for key in MODULE_ALIASES
    for parts in (key.split("."),)
    for i in range(1, len(parts))
)


class _LegacyAliasFinder(importlib.abc.MetaPathFinder):
    _xcsoa_legacy_alias_finder = True

    def find_spec(self, fullname, path=None, target=None):
        canonical = MODULE_ALIASES.get(fullname)
        if canonical is None:
            if fullname in _ALIAS_NAMESPACE_PREFIXES:
                return importlib.util.spec_from_loader(fullname, _NamespaceAliasLoader(), is_package=True)
            return None
        target_spec = importlib.util.find_spec(canonical)
        if target_spec is None:
            raise ModuleNotFoundError(canonical, name=canonical)
        return importlib.util.spec_from_file_location(
            fullname, target_spec.origin,
            loader=_AliasLoader(fullname, canonical, target_spec))


def install_legacy_imports():
    """Register the stateless name bridge once; no runtime or source is opened."""
    if not any(getattr(finder, '_xcsoa_legacy_alias_finder', False)
               for finder in sys.meta_path):
        sys.meta_path.insert(0, _LegacyAliasFinder())
