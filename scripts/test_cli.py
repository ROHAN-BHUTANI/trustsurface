import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trustsurface.ai.judge import SYSTEM  # noqa: E402

p = subprocess.run(["claude", "-p", "--model", "claude-haiku-5-5", "--output-format", "json", "--tools", "", "--no-session-persistence",
                    "--system-prompt", SYSTEM],
                   input="ASSET: x (environment: production)\nDETECTED COMPONENT: nginx 1.18.0 (detection confidence 0.9)\nEVIDENCE:\nE1: Server header 'nginx/1.18.0 (Ubuntu)'\n\nCVE: CVE-2021-23017  CVSS: 7.7  In CISA KEV: False\nDESCRIPTION: A security issue in nginx resolver was identified, which might allow an attacker who is able to forge UDP packets from the DNS server to cause 1-byte memory overwrite.\nVERSION RULE RESULT: affected range (<1.20.1).\nDecide applicability to this deployment.",
                   capture_output=True, text=True, timeout=150, encoding="utf-8")
print(p.returncode)
j = json.loads(p.stdout)
print(j["result"][:600])
print("cost", j.get("total_cost_usd"))

