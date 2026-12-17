"""Evidence-bound CVE applicability judge (the AI component of F6).

Contract
  * Input is structured, numbered evidence only. The model sees no ground truth and no free web access.
  * Output is strict JSON: verdict (applicable | not_applicable | uncertain), confidence, cited evidence
    numbers, unverified prerequisites, rationale.
  * Evidence binding: a verdict other than "uncertain" is accepted only if it cites at least one evidence
    number that really was in the prompt. Otherwise it is downgraded to "uncertain".
  * The judge never creates findings. It can only confirm, demote or reject candidates produced by the
    deterministic version matcher.

Providers (TRUSTSURFACE_JUDGE):
  off         no judge (rules-only baseline)
  replay      read recorded model responses from ai/judge_cache.jsonl (default when the cache exists);
              a prompt with no recorded response is left undecided and counted as a cache miss
  anthropic   Anthropic Messages API, needs ANTHROPIC_API_KEY (model: TRUSTSURFACE_JUDGE_MODEL)
  claude_cli  local `claude -p` (development use). Add --record to append responses to the cache
"""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import requests

CACHE_PATH = Path(__file__).with_name("judge_cache.jsonl")
PROMPT_VERSION = "v2"
DEFAULT_MODEL = os.environ.get("TRUSTSURFACE_JUDGE_MODEL", "claude-sonnet-5-5")

SYSTEM = (
    "You are a vulnerability analyst assistant inside an attack-surface management product. "
    "Decide whether ONE known CVE applies to ONE observed deployment, using ONLY the numbered evidence given. "
    "Do not use outside knowledge about this specific organisation. You may use general technical knowledge about "
    "how the software works (for example that distribution vendors backport fixes without changing the upstream "
    "version string, or that a vulnerability needs a module or configuration to be reachable). "
    "Calibration rules. 'applicable': the vulnerable component and version are observed, and the CVE needs no "
    "non-default module, directive or configuration to be reachable (a vulnerable client-side library served to "
    "browsers counts as present and applicable). 'not_applicable': the evidence contradicts the CVE (for example the "
    "CVE needs a non-default module or directive that nothing suggests is enabled, or the product or platform differs). "
    "'uncertain': only when a specific unobserved fact would genuinely flip the answer and the CVE is not clearly "
    "default-reachable; do not answer 'uncertain' merely because backporting is theoretically possible or because "
    "the evidence is a banner. List unverified prerequisites in any case. "
    "Never claim certainty the evidence cannot support. Every non-uncertain verdict must cite evidence numbers. "
    "Reply with ONE JSON object and nothing else: "
    '{"verdict":"applicable|not_applicable|uncertain","confidence":0.0-1.0,"cited_evidence":[numbers],'
    '"unverified_prerequisites":["..."],"rationale":"one or two sentences"}'
)


def build_prompt(inp: dict) -> str:
    ev = "\n".join(f"E{i + 1}: {e['text']}" for i, e in enumerate(inp["evidence"]))
    c = inp["cve"]
    return (
        f"ASSET: {inp['asset']} (environment: {inp['env']})\n"
        f"DETECTED COMPONENT: {inp['product']} {inp['version']} (detection confidence {inp['tech_confidence']})\n"
        f"EVIDENCE:\n{ev}\n\n"
        f"CVE: {c['id']}  CVSS: {c.get('cvss')}  In CISA KEV: {c.get('kev')}\n"
        f"DESCRIPTION: {c['description']}\n"
        f"VERSION RULE RESULT: the detected version falls inside the affected range ({c.get('range')}).\n"
        "Decide applicability to this deployment."
    )


def prompt_key(prompt: str) -> str:
    return hashlib.sha256((PROMPT_VERSION + SYSTEM + prompt).encode()).hexdigest()[:24]


def _extract_json(text: str):
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def validate(raw, n_evidence: int):
    """Enforce the evidence-binding contract. Returns a normalised dict."""
    if not isinstance(raw, dict) or raw.get("verdict") not in ("applicable", "not_applicable", "uncertain"):
        return {"verdict": "uncertain", "confidence": 0.0, "cited": [], "prerequisites": [], "rationale": "invalid judge output",
                "downgraded": True}
    nums = [str(x).strip().lstrip("Ee") for x in (raw.get("cited_evidence") or [])]
    cited = sorted({int(n) for n in nums if n.isdigit() and 1 <= int(n) <= n_evidence})
    try:
        conf = max(0.0, min(1.0, float(raw.get("confidence", 0))))
    except (TypeError, ValueError):
        conf = 0.0
    out = {"verdict": raw["verdict"], "confidence": conf, "cited": cited,
           "prerequisites": [str(x) for x in raw.get("unverified_prerequisites", [])][:5],
           "rationale": str(raw.get("rationale", ""))[:400], "downgraded": False}
    if out["verdict"] != "uncertain" and not cited:
        out.update(verdict="uncertain", confidence=min(conf, 0.3), downgraded=True,
                   rationale="[downgraded: no valid evidence cited] " + out["rationale"])
    return out


class Judge:
    def __init__(self, provider: str | None = None, record: bool = False):
        prov = provider or os.environ.get("TRUSTSURFACE_JUDGE")
        if not prov:
            prov = "replay" if CACHE_PATH.exists() else "off"
        self.provider, self.record = prov, record
        self.stats = {"calls": 0, "cache_hits": 0, "cache_misses": 0, "downgraded": 0}
        self._cache = None

    def _load_cache(self):
        if self._cache is None:
            self._cache = {}
            if CACHE_PATH.exists():
                for line in CACHE_PATH.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        d = json.loads(line)
                        self._cache[d["key"]] = d
        return self._cache

    def _append(self, key, prompt, response, model):
        rec = {"key": key, "prompt_version": PROMPT_VERSION, "provider": self.provider, "model": model, "response": response}
        with CACHE_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        self._load_cache()[key] = rec

    def _call_live(self, prompt: str):
        if self.provider == "anthropic":
            r = requests.post("https://api.anthropic.com/v1/messages", timeout=90,
                              headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01",
                                       "content-type": "application/json"},
                              json={"model": DEFAULT_MODEL, "max_tokens": 500, "system": SYSTEM,
                                    "messages": [{"role": "user", "content": prompt}]})
            r.raise_for_status()
            return r.json()["content"][0]["text"]
        if self.provider == "claude_cli":
            p = subprocess.run(["claude", "-p", "--model", DEFAULT_MODEL, "--output-format", "json", "--tools", "", "--no-session-persistence",
                                "--system-prompt", SYSTEM],
                               input=prompt, capture_output=True, text=True, timeout=180, encoding="utf-8")
            if p.returncode != 0:
                raise RuntimeError(p.stderr[:300])
            return json.loads(p.stdout)["result"]
        raise ValueError(self.provider)

    def judge(self, inp: dict):
        """Returns a validated judgement dict, or None when the judge is off / has no recorded answer."""
        if self.provider == "off":
            return None
        prompt = build_prompt(inp)
        key = prompt_key(prompt)
        self.stats["calls"] += 1
        cache = self._load_cache()
        if key in cache:
            self.stats["cache_hits"] += 1
            text, model = cache[key]["response"], cache[key].get("model", "")
        elif self.provider == "replay":
            self.stats["cache_misses"] += 1
            return None
        else:
            text, model = self._call_live(prompt), DEFAULT_MODEL
            if self.record:
                self._append(key, prompt, text, model)
        out = validate(_extract_json(text), len(inp["evidence"]))
        out.update(model=model, provider=self.provider, key=key)
        if out["downgraded"]:
            self.stats["downgraded"] += 1
        return out
