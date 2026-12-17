"""Loads the lab world. A runtime copy (data/world_runtime.json) overrides the base file so the
monitoring demo can mutate the estate and the lab server and transport both see the change."""
import json
from pathlib import Path

from .config import DATA_DIR, WORLD_PATH

RUNTIME_PATH = DATA_DIR / "world_runtime.json"
_cache = {}


def active_path() -> Path:
    return RUNTIME_PATH if RUNTIME_PATH.exists() else Path(WORLD_PATH)


def load_world() -> dict:
    p = active_path()
    key = (str(p), p.stat().st_mtime_ns)
    if _cache.get("key") != key:
        _cache["key"] = key
        _cache["world"] = json.loads(p.read_text(encoding="utf-8"))
    return _cache["world"]
