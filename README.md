# TrustSurface

Evidence-first attack surface intelligence with dependency blast-radius risk ranking (AUreka, problem statement P4).

**Try it in 30 seconds, no install:** https://trustsurface-six.vercel.app (mirror: https://rohan-bhutani.github.io/trustsurface/; recorded run on a fictional lab estate; read-only).

**Principle: no evidence, no finding.** Every asset, technology, API, CVE and third party links to stored evidence rows, and
the AI judge may only reason over numbered evidence and must cite it.

## What it does
1. Passive discovery (CT logs, DNS, RDAP, Wayback) gated by an HMAC-signed scope allow-list.
2. Attribution (probability, not a yes/no) and environment classification (prod / uat / dev), each with reasons.
3. Technology and version detection, API inventory (OpenAPI, SOAP/WSDL, GraphQL), exposed manifests (package.json -> OSV).
4. CVE mapping: version-range match, then prerequisite rules, then an evidence-bound LLM judge; KEV and EPSS enrichment.
5. Third-party discovery with risk signals and attack paths third party -> asset -> business service.
6. Risk = exposure x exploitability x severity x blast radius x confidence, with a written explanation.
7. Change monitoring (snapshot diff, webhook via `TRUSTSURFACE_WEBHOOK`).
8. Fix-first plan: the smallest set of remediations that removes the most risk points, with the cumulative effect (greedy, effort not modelled).
9. Tamper-evident evidence ledger: SHA-256 hash chain over every observation; the dashboard verifies it and a test proves an edited row is caught. A chain is not a signature or timestamp authority.
10. React dashboard with graph and evidence drawers.

## Run (Windows PowerShell, Python 3.12, Node 20+)
```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
python lab\build_world.py            # builds the fictional estate, ground truth, signed scope
python -m lab.server                 # separate terminal; serves the fictional estate on 127.0.0.1:18080
cd web; npm install; npm run build; cd ..
.venv\Scripts\python -m uvicorn trustsurface.api:app --port 8000   # open http://127.0.0.1:8000
```
Then use **Run scan**, **Lab: simulate change**, **Run scan** to watch change detection.

Static demo rebuild: `python scripts/export_static.py` then `cd web; $env:VITE_STATIC='true'; npm run build:demo` (output in `docs/`).

Tests (19): `python -m pytest -q tests`. Evaluation (needs the lab server): `python eval/run_eval.py` -> `eval/RESULTS.md`.

## Hard cases (what it gets wrong)
Six adversarial cases were planted with expected outcomes fixed first (`eval/RESULTS.md`, `eval/HARD_BASELINE.md`). First run: 5 of 6 failed. Fixes were then designed from those failures (corroborated registrant claims, nameserver signal, unresolved-name gate, coverage-gap finding), so 3 now pass on the same cases they were tuned on. 3 still fail by design limits: a version-hiding banner (now flagged as a coverage gap, still not detected), a misleading hostname (environment misclassified), and a Debian-backport banner that the AI judge falsely confirms on 2 of 8 held-out candidates (held-out precision 0.667, recall 1.0). Judge prompt v2 probably over-corrected v1.

## Honest limits
- The estate is a synthetic, fictional lab (`.example` domains). Metrics measure the pipeline against planted truth, not field accuracy. No real organisation was scanned.
- The default judge provider is `replay`: real model outputs (claude-haiku-5-5) recorded in `trustsurface/ai/judge_cache.jsonl`, so the demo needs no key or network. Set `TRUSTSURFACE_JUDGE=anthropic` (with `ANTHROPIC_API_KEY`) or `claude_cli` for live calls.
- Judge prompt v2 was recalibrated after v1 answered "uncertain" on all 22 candidates. This was tuned on the same 27 labelled candidates, so the ablation's judge row is optimistic. v1 results: precision 0.875, recall 0.636.
- Database is SQLite by default; `DATABASE_URL` accepts PostgreSQL but that path is untested. The Dockerfile has not been built (no Docker daemon available when written).
- The scope signing key defaults to a development value. Set `TRUSTSURFACE_SCOPE_KEY` for any real use.
- Live passive mode uses crt.sh, which was returning intermittent 502s; discovery there is best-effort.
- Detection only. The tool never exploits anything and refuses hosts outside the signed scope.
