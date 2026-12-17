"""Reads the local vulnerability feeds written by scripts/refresh_feeds.py."""
import json
from functools import lru_cache

from .config import FEEDS_DIR


@lru_cache(maxsize=1)
def load():
    def rd(name, default):
        p = FEEDS_DIR / name
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else default
    kev = rd("kev.json", {"entries": {}})
    return {"kev": kev.get("entries", {}), "kev_version": kev.get("catalog_version"),
            "cves": rd("cves.json", {}), "epss": rd("epss.json", {}), "osv": rd("osv_cache.json", {}),
            "meta": rd("meta.json", {})}


def reload():
    load.cache_clear()
    return load()
