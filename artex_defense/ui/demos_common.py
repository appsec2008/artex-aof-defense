"""Shared helpers for UI demos: load chapter modules by path, parse inputs."""
import importlib.util
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

_cache = {}


def load(folder, module):
    """Load a chapter module (folders have hyphens, so load by file path).

    Names are fixed in the demo definitions, never user input; the
    shape check keeps it that way (no path traversal through load()).
    """
    if not re.fullmatch(r"ch\d\d-[a-z0-9-]+", folder or "") \
            or not re.fullmatch(r"[a-z0-9_]+", module or ""):
        raise ValueError(f"not a chapter module: {folder!r}/{module!r}")
    key = (folder, module)
    if key not in _cache:
        path = os.path.join(ROOT, folder, module + ".py")
        if os.path.commonpath([ROOT, os.path.abspath(path)]) != ROOT:
            raise ValueError(f"chapter module escapes the repo: {path}")
        spec = importlib.util.spec_from_file_location(
            "demo_" + folder.replace("-", "_") + "_" + module, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _cache[key] = mod
    return _cache[key]


def lines_of(value):
    return [ln.strip() for ln in (value or "").splitlines() if ln.strip()]


def csv_of(value):
    return [p.strip() for p in (value or "").replace("\n", ",").split(",") if p.strip()]


def result(verdict, headline, lines):
    assert verdict in ("allow", "deny", "info")
    return {"verdict": verdict, "headline": headline,
            "lines": [str(ln) for ln in lines]}
