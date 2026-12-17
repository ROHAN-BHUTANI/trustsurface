import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("TRUSTSURFACE_DATA", ROOT / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{(DATA_DIR / 'trustsurface.db').as_posix()}")
WORLD_PATH = Path(os.environ.get("TRUSTSURFACE_WORLD", ROOT / "lab" / "world.json"))
SCOPE_PATH = Path(os.environ.get("TRUSTSURFACE_SCOPE", ROOT / "scope" / "lab_scope.json"))
# Dev default only. Set a real secret for any non-lab scope. Documented in the README.
SCOPE_KEY = os.environ.get("TRUSTSURFACE_SCOPE_KEY", "dev-only-scope-key-change-me")
FEEDS_DIR = Path(os.environ.get("TRUSTSURFACE_FEEDS", ROOT / "feeds"))
LAB_PORT = int(os.environ.get("TRUSTSURFACE_LAB_PORT", "18080"))
HTTP_TIMEOUT = float(os.environ.get("TRUSTSURFACE_HTTP_TIMEOUT", "6"))
USER_AGENT = "TrustSurface-EASM/1.0 (authorised passive assessment)"
