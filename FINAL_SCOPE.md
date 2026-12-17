# TrustSurface: FINAL SCOPE (frozen)

Status: FROZEN on 2026-12-17. This is the single source of truth for the AUreka prototype submission.
Change control: a change is allowed only if it (a) fixes a bug, (b) removes a blocker, or (c) is written into section 11 with a reason. Everything else is rejected.

Sources used to build this scope (verified, not assumed):
- Official P4 problem statement and evaluation weights: `inputs/p4_statement/statement_from_docx.txt`
- The team's own submitted idea, "TrustSurface" (HackerEarth, Idea Phase, shortlisted)
- Organiser emails: submission = public GitHub repo + PPT (mandatory), live demo link (optional), via HackerEarth; Teams demo next; finale tentatively 28 Dec, Jaipur
- Deadline: 20 Dec 2026, 11:59 PM IST. Team: solo (Rohan Bhutani).

## 1. Goal (one sentence)
A working External Attack Surface and Supply Chain Intelligence platform that automatically answers, with evidence for every claim: what does the organisation expose, what does it depend on, what is vulnerable, what changed, and where is the greatest external risk.

## 2. Who it is for, and why it beats the alternative
- User: a bank security team (CISO office, vulnerability management, third-party risk).
- Today: separate scanners and spreadsheets; CVE lists ranked by CVSS alone; no link between an exposed asset and the business service behind it; many false positives from banner-only matching.
- Our differentiators (each is testable, see section 8):
  1. Evidence ledger: no evidence, no finding. Every finding opens its raw observation, source, time and confidence.
  2. Evidence-bound AI judge: deterministic matching first; the model only judges ambiguous CVE applicability from structured evidence and must cite it. We measure rules-only vs rules+AI.
  3. Blast-radius ranking: risk uses how much business sits behind an asset or third party, not CVSS alone.
  4. Change-first monitoring: snapshots and a diff engine.
  5. Passive and authorised by design: HMAC-signed scope allow-list gates every request.

## 3. Evaluation criteria mapped to deliverables (official weights)
| Criterion | Weight | Where it is delivered | Acceptance test |
|---|---|---|---|
| External Asset Discovery | 15% | F1 | All planted lab assets found; precision and recall reported |
| Asset Attribution | 10% | F2 | Decoy assets rejected; confidence shown |
| Website/API Inventory | 10% | F3 | REST, SOAP, GraphQL all found in lab |
| Environment Classification | 5% | F4 | Accuracy on labelled lab hosts |
| Technology & Version Detection | 10% | F5 | Product, version, evidence, confidence per asset |
| CVE Mapping Accuracy | 10% | F6 | FP rate with and without AI judge |
| Third-Party Discovery | 10% | F7 | All planted third parties found |
| Risk Prioritisation | 10% | F8 | Ranking agrees with the lab ground-truth order |
| AI/ML Innovation | 10% | F6 judge, F2 attribution scoring, F4 classifier | Ablation table |
| Continuous Monitoring | 5% | F9 | Planted change detected within one cycle |
| Dashboard & Visualization | 5% | F10 | Walkthrough of all 7 inventories + graph |

## 4. In-scope features (the only features)
- F1 Discovery (passive): certificate transparency, DNS (A/AAAA/CNAME/MX/NS/TXT), RDAP/WHOIS, ASN, historical hostnames (Wayback), reverse links from page content. Output: domains, subdomains, IPs, ASNs, certificates, CDN/WAF hints, TLS properties, open web ports on allow-listed hosts only.
- F2 Attribution: score whether an asset belongs to the organisation from combined evidence (cert org/SAN, RDAP org, ASN, naming, page content). Output: probability plus the reasons. Shadow assets = attributed assets not in the declared inventory.
- F3 Website and API inventory: HTTP fetch on allow-listed hosts; detect REST (OpenAPI/Swagger), SOAP (WSDL), GraphQL (benign `__typename` query only); record version, documentation exposure, auth mechanism hints.
- F4 Environment classification: Production, UAT, QA, Development, Testing, Sandbox from hostname, content, headers and cert signals.
- F5 Technology and version detection: server, framework, CMS, language, JS libraries, DB hints; each with product, version, evidence, confidence.
- F6 CVE mapping: product normalisation (CPE-style), version-range matching, CVSS, EPSS, CISA KEV. AI judge for ambiguous cases with cited evidence. Output confidence per finding.
- F7 Third-party and dependency discovery: scripts, iframes, CSP and DNS CNAME to SaaS, payment, analytics, CDN, CRM; exposed manifests (package.json, SBOM) checked against OSV.
- F8 Risk prioritisation: `risk = exposure x exploitability(EPSS,KEV) x severity(CVSS) x blast_radius x confidence`, one-line explanation per score. Blast radius comes from the business-service map.
- F9 Continuous monitoring: scheduler, snapshots, diff engine (new asset, new tech, version change, new cert, new dependency, new vuln), plus a webhook out.
- F10 Dashboard: executive overview answering the five questions; asset, API, infrastructure, vulnerability, third-party and shadow inventories; change feed; every item opens its evidence.
- F11 Attack surface graph: interactive graph of organisation, assets, technologies, vulnerabilities, third parties and business services; attack-path view from a third party to business services, with an explanation.

## 5. Explicitly out of scope
Exploitation or active vulnerability scanning; port scanning beyond web ports on allow-listed hosts; brute forcing; authentication testing; email or SIEM integrations beyond a generic webhook; multi-tenant auth and RBAC; mobile app; real AU Bank targets (no authorisation exists); any claim about AU Bank systems.

## 6. Safety and authorisation (hard rules)
- Default scope is the local lab estate only.
- Every outbound request passes the scope gate. Hosts not in the HMAC-signed allow-list are refused and logged.
- Active or probing checks off by default; enabled per scope entry by an explicit flag.
- Detection only. No exploit code, no payloads.

## 7. Architecture (as built)
- Backend: Python 3.12, FastAPI, SQLAlchemy 2 (SQLite by default, PostgreSQL by `DATABASE_URL`), background scheduler.
- Evidence ledger: append-only table; every finding references evidence rows.
- Data feeds: CISA KEV, FIRST EPSS, NVD, OSV; refreshed by script into a local cache, with a bundled snapshot so the demo works offline. Snapshot values come only from the real feeds; none are typed by hand.
- Lab estate: a local multi-virtual-host HTTP server plus a DNS/CT/RDAP fixture world for a fictional bank "lab-bank.example", with planted ground truth: shadow hosts, decoy lookalike domains, an outdated stack, a risky third-party script, REST/SOAP/GraphQL endpoints, an exposed manifest.
- AI judge: pluggable provider (Anthropic or OpenAI by env var; recorded-judgment cache for offline replay; rules-only fallback). Replayed results are labelled as replayed.
- Frontend: React + Vite + Cytoscape, built into static files served by FastAPI.
- Packaging: `docker compose up` and a plain `python` run path; tests with pytest.

## 8. Success metrics (reported from real runs, never hand-entered)
- Discovery precision and recall vs lab ground truth.
- Attribution: decoys rejected, shadow assets found.
- Classification accuracy; tech-detection accuracy.
- CVE false-positive rate and recall: rules-only vs rules+AI.
- Ranking agreement with a ground-truth order (Spearman or top-k overlap).
- Time to detect a planted change (cycles and seconds).
- Known limits are stated in the deck: passive data can be stale, attribution is probabilistic, the lab is synthetic and results on it are not field accuracy.

## 9. Iteration plan (self-adaptive loop: plan, build, test, risk review, fix)
| Iter | Date | Output | Exit gate |
|---|---|---|---|
| I1 | 17 Dec | Repo, DB, ledger, scope gate, lab estate, collectors | Lab discovery test green |
| I2 | 18 Dec | Attribution, classification, tech detection, CVE mapping | Metrics script runs |
| I3 | 18-19 Dec | Third parties, API inventory, graph model, risk ranking | Ranking test green |
| I4 | 19 Dec | Scheduler, diff engine, API, dashboard, graph UI | Full demo path works |
| I5 | 19 Dec | AI judge, ablation harness | Table produced from a real run |
| I6 | 20 Dec | Bug bash, docs, PPT, GitHub push, demo script | FREEZE at 2 PM; submit by 8 PM |
Each iteration ends with: tests, a risk review (top 3 risks and mitigations), a bug list, and fixes before the next iteration starts.

## 10. Deliverables
1. Public GitHub repo with source, README, tests, `docker compose`, demo script.
2. PPT: problem and solution, features, architecture, screenshots and walkthrough, metrics and results, innovations and differentiators.
3. Optional demo link only if a stable free host works; otherwise a recorded demo video.
Submission is made by the team leader through HackerEarth (not by Claude).

## 11. Change log after freeze
- 2026-12-17: Database default is SQLite (PostgreSQL via `DATABASE_URL`, untested). Not a scope reduction in capability; deployment simplification.
- 2026-12-17: "Calibrated confidence" is an evidence-weighted heuristic; its quality is reported with a Brier score, not claimed as calibrated.
- 2026-12-17: Judge prompt v1 returned "uncertain" for all 22 candidates; recalibrated to v2 (bug fix, not new scope). v2 was tuned on the same labelled lab candidates; both results are reported.
