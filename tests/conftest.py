import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
(ROOT / "data").mkdir(exist_ok=True)
os.environ["DATABASE_URL"] = f"sqlite:///{(ROOT / 'data' / 'test.db').as_posix()}"
