"""Record real model judgments for every ambiguous candidate in a scan into trustsurface/ai/judge_cache.jsonl.

Development use only. Needs the local `claude` CLI (or set TRUSTSURFACE_JUDGE=anthropic with ANTHROPIC_API_KEY).
Replaying the recorded judgments (the default) needs no network and no key.
Run (lab server must be up):  python scripts/record_judgments.py
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("TRUSTSURFACE_JUDGE_MODEL", "claude-haiku-5-5")

from trustsurface.ai.judge import Judge  # noqa: E402
from trustsurface.pipeline import run_scan  # noqa: E402

provider = os.environ.get("TRUSTSURFACE_JUDGE", "claude_cli")
j = Judge(provider, record=True)
sid = run_scan(judge=j)
print("scan", sid, j.stats)
