"""Resolve existing physical owners under the injected studio root without creating storage."""
from pathlib import Path


def workspace_path(studio, layout=None):
    studio = Path(studio)
    flat, legacy = studio / 'Workspace', studio / 'R3' / 'Workspace'
    if layout not in (None, 'studio-v1', 'r3'):
        raise ValueError('UNKNOWN_STUDIO_STORAGE_LAYOUT')
    if layout:
        return flat if layout == 'studio-v1' else legacy
    if legacy.exists() and flat.exists():
        raise ValueError('AMBIGUOUS_WORKSPACE_SELECT_DEPLOYMENT_LAYOUT')
    return legacy if legacy.exists() else flat


def summary_paths(workspace):
    workspace = Path(workspace)
    if workspace.parent.name == 'R3':
        return workspace / 'Summaries', workspace / 'F0'
    root = workspace.parent / 'Summaries'
    return root, root
