import sys, json
sys.path.insert(0, ".")
from trustsurface.pipeline import run_scan
from trustsurface.ai.judge import Judge
sid = run_scan(judge=Judge("off"))
print("scan", sid)
