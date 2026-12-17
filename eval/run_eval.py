"""Evaluation harness. Compares platform output with the planted lab ground truth (eval/ground_truth.json).
ONLY this harness reads the ground truth; tests/test_no_leakage.py enforces that.

Run (lab server must be up):  python eval/run_eval.py
Writes eval/results.json and eval/RESULTS.md.
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from lab import mutate  # noqa: E402
from trustsurface.ai.judge import Judge  # noqa: E402
from trustsurface.analysis import classify as cls  # noqa: E402
from trustsurface.models import ApiEndpoint, Asset, Change, Evidence, Finding, SessionLocal, Technology, ThirdParty  # noqa: E402
from trustsurface.pipeline import run_scan  # noqa: E402

TRUTH = json.loads((ROOT / "eval" / "ground_truth.json").read_text(encoding="utf-8"))


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}


def evaluate(s, sid):
    out = {}
    assets = list(s.scalars(select(Asset).where(Asset.scan_id == sid)))
    owned = {a.name for a in assets if a.owned}
    truth_owned = set(TRUTH["org_hosts"]) | set(TRUTH["attributed_extra_domains"])
    out["discovery_and_attribution"] = prf(len(owned & truth_owned), len(owned - truth_owned), len(truth_owned - owned))
    out["discovery_and_attribution"]["missed"] = sorted(truth_owned - owned)
    out["discovery_and_attribution"]["false_attribution"] = sorted(owned - truth_owned)
    decoys = set(TRUTH["decoys"])
    found_decoys = {a.name for a in assets if a.name in decoys}
    out["decoys"] = {"decoys_surfaced_as_candidates": len(found_decoys), "decoys_total": len(decoys),
                     "decoys_wrongly_attributed": sorted(a.name for a in assets if a.name in decoys and a.owned)}
    brier = [((a.attribution - (1.0 if a.name in truth_owned else 0.0)) ** 2) for a in assets if a.name in truth_owned or a.name in decoys]
    out["attribution_brier_score"] = round(sum(brier) / len(brier), 4) if brier else None

    pred_shadow = {a.name for a in assets if a.shadow}
    out["shadow_assets"] = prf(len(pred_shadow & set(TRUTH["shadow"])), len(pred_shadow - set(TRUTH["shadow"])), len(set(TRUTH["shadow"]) - pred_shadow))

    env_ok = sum(1 for a in assets if a.name in TRUTH["env"] and a.env == TRUTH["env"][a.name])
    out["environment_classification_lab"] = {"correct": env_ok, "total": len(TRUTH["env"]), "accuracy": round(env_ok / len(TRUTH["env"]), 3),
                                              "wrong": {a.name: {"predicted": a.env, "truth": TRUTH["env"][a.name]} for a in assets if a.name in TRUTH["env"] and a.env != TRUTH["env"][a.name]}}
    held = cls.generate(11, 1500, cls.FUNCS_HELD, cls.ORGS_HELD)
    ok = sum(1 for h, e in held if cls.classify(h, None)[0] == e)
    prod = [(h, e) for h, e in held if e == "production"]
    out["environment_classification_heldout_hostnames"] = {"n": len(held), "accuracy": round(ok / len(held), 3),
                                                            "production_hosts_misflagged_nonprod": sum(1 for h, _ in prod if cls.classify(h, None)[0] != "production"),
                                                            "production_hosts": len(prod),
                                                            "note": "synthetic grammar; function words and organisations unseen in training; environment tokens seen in training"}

    apis = {(x.asset, x.kind) for x in s.scalars(select(ApiEndpoint).where(ApiEndpoint.scan_id == sid))}
    truth_apis = {(h, k) for h, k in TRUTH["apis"].items()}
    out["api_inventory"] = prf(len(apis & truth_apis), len(apis - truth_apis), len(truth_apis - apis))

    techs = {(t.asset, t.product): t.version for t in s.scalars(select(Technology).where(Technology.scan_id == sid))}
    total = ok_t = 0
    miss = []
    for host, d in TRUTH["tech"].items():
        for prod_name, ver in d.items():
            total += 1
            if (host, prod_name) in techs and techs[(host, prod_name)] == ver:
                ok_t += 1
            else:
                miss.append(f"{host}:{prod_name}")
    out["technology_detection"] = {"correct": ok_t, "total": total, "accuracy": round(ok_t / total, 3), "missed": miss}

    finds = [f for f in s.scalars(select(Finding).where(Finding.scan_id == sid, Finding.source == "cve"))]
    labels = TRUTH["cve_labels"]
    unlabelled = [f"{f.asset}|{f.cve}" for f in finds if f"{f.asset}|{f.cve}" not in labels]

    def score(pred):
        tp = fp = fn = tn = 0
        for f in finds:
            k = f"{f.asset}|{f.cve}"
            if k not in labels:
                continue
            truth, rep = labels[k], pred(f)
            tp += truth and rep
            fp += (not truth) and rep
            fn += truth and not rep
            tn += (not truth) and not rep
        r = prf(tp, fp, fn)
        r["false_positive_rate"] = round(fp / (fp + tn), 3) if fp + tn else 0.0
        return r
    out["cve_mapping"] = {
        "candidates": len(finds), "unlabelled_candidates": unlabelled,
        "A_rules_only_version_match": score(lambda f: True),
        "B_plus_prerequisite_rules": score(lambda f: f.rules_status == "matched"),
        "C_plus_ai_judge": score(lambda f: f.status in ("confirmed", "likely")),
        "judge_uncertain_true_positives_lost": sorted(f"{f.asset}|{f.cve}" for f in finds if labels.get(f"{f.asset}|{f.cve}") and f.status == "uncertain"),
        "judge_verdicts": {v: sum(1 for f in finds if f.judge and f.judge.get("verdict") == v) for v in ("applicable", "not_applicable", "uncertain")},
        "judge_downgraded_for_missing_evidence": sum(1 for f in finds if f.judge and f.judge.get("downgraded")),
    }
    osv = [f for f in s.scalars(select(Finding).where(Finding.scan_id == sid, Finding.source == "osv"))]
    exp = TRUTH["dependency_vulns_expected"]
    out["dependency_vulns"] = {h: {p: sum(1 for f in osv if f.asset == h and f.product == p) for p in pk} for h, pk in exp.items()}

    tps = list(s.scalars(select(ThirdParty).where(ThirdParty.scan_id == sid)))
    found = {t.name for t in tps}
    truth_tp = set(TRUTH["third_parties"])
    out["third_party_discovery"] = prf(len(found & truth_tp), len(found - truth_tp), len(truth_tp - found))
    out["third_party_discovery"]["missed"] = sorted(truth_tp - found)
    out["third_party_discovery"]["extra"] = sorted(found - truth_tp)
    top_tp = max(tps, key=lambda t: t.risk)
    out["risky_third_party_ranked_first"] = {"top": top_tp.name, "expected": TRUTH["risky_third_party"], "ok": top_tp.name == TRUTH["risky_third_party"]}

    hosts = [a for a in assets if a.owned and a.kind == "host"]
    ranked = [a.name for a in sorted(hosts, key=lambda a: -a.risk)]
    top3 = set(ranked[:3])
    out["risk_ranking"] = {"ranking": ranked, "top3_overlap_with_reviewer": len(top3 & set(TRUTH["risk_top3_set"])), "top3_expected": TRUTH["risk_top3_set"],
                           "monotonicity_netbanking_above_uat": ranked.index(f"netbanking.lab-bank.example") < ranked.index("uat.lab-bank.example"),
                           "note": "the reviewer top-3 is the designer's subjective judgement; the monotonicity pair is an objective property (same CVEs, higher business criticality)"}

    ev_ids = {e for (e,) in s.execute(select(Evidence.id))}
    reported = [f for f in s.scalars(select(Finding).where(Finding.scan_id == sid)) if f.status in ("confirmed", "likely")]
    out["evidence_integrity"] = {"reported_findings": len(reported), "without_evidence": sum(1 for f in reported if not f.evidence_ids),
                                 "dangling_evidence_refs": sum(1 for f in reported for e in f.evidence_ids if e not in ev_ids)}
    return out


def main():
    mutate.reset()
    t0 = time.time()
    sid = run_scan(judge=Judge())
    out = {"baseline_scan_id": sid, "baseline_scan_seconds": round(time.time() - t0, 2)}
    with SessionLocal() as s:
        out.update(evaluate(s, sid))
        from trustsurface import feeds
        out["feeds"] = feeds.load()["meta"]
    out["judge"] = {"provider": Judge().provider}

    # continuous monitoring: mutate the estate, rescan, check the diff
    mutate.apply()
    t1 = time.time()
    sid2 = run_scan(judge=Judge())
    detect_s = round(time.time() - t1, 2)
    with SessionLocal() as s:
        ch = [(c.kind, c.subject) for c in s.scalars(select(Change).where(Change.scan_id == sid2))]
    expect = {"new_asset": any(k == "new_asset" and "promo" in x for k, x in ch),
              "version_change": any(k == "version_change" and "netbanking" in x for k, x in ch),
              "vulnerability_resolved": any(k == "vulnerability_resolved" and "CVE-2021-41773" in x for k, x in ch),
              "new_third_party": sum(1 for k, x in ch if k == "new_third_party") >= 2}
    out["continuous_monitoring"] = {"planted_changes_detected": expect, "all_detected": all(expect.values()), "scans_needed": 1,
                                    "seconds_to_detect": detect_s, "changes_total": len(ch), "changes": [f"{k}: {x}" for k, x in ch]}
    mutate.reset()
    run_scan(judge=Judge())  # leave the database in the baseline state
    (ROOT / "eval" / "results.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    write_md(out)
    print(json.dumps({k: out[k] for k in out if k not in ("feeds",)}, indent=1))


def write_md(r):
    c = r["cve_mapping"]
    rows = [("A. version match only", c["A_rules_only_version_match"]), ("B. + prerequisite rules", c["B_plus_prerequisite_rules"]),
            ("C. + evidence-bound AI judge", c["C_plus_ai_judge"])]
    md = ["# TrustSurface evaluation (lab estate)", "",
          "Generated by `python eval/run_eval.py` from a real run. The lab is synthetic: these numbers measure the pipeline against planted truth, not field accuracy.", "",
          "## CVE mapping ablation", "", "| Stage | TP | FP | FN | Precision | Recall | F1 | FP rate |", "|---|---|---|---|---|---|---|---|"]
    for n, m in rows:
        md.append(f"| {n} | {m['tp']} | {m['fp']} | {m['fn']} | {m['precision']} | {m['recall']} | {m['f1']} | {m['false_positive_rate']} |")
    md += ["", f"Candidates: {c['candidates']}; unlabelled: {len(c['unlabelled_candidates'])}; judge verdicts: {c['judge_verdicts']}; true positives lost to 'uncertain': {c['judge_uncertain_true_positives_lost']}", "",
           "## Other metrics", ""]
    for k in ("discovery_and_attribution", "shadow_assets", "api_inventory", "third_party_discovery"):
        m = r[k]
        md.append(f"- **{k}**: precision {m['precision']}, recall {m['recall']} (tp {m['tp']}, fp {m['fp']}, fn {m['fn']})")
    md.append(f"- **attribution Brier score**: {r['attribution_brier_score']}; decoys wrongly attributed: {r['decoys']['decoys_wrongly_attributed']}")
    md.append(f"- **environment classification (lab hosts)**: {r['environment_classification_lab']['accuracy']}; held-out hostnames: {r['environment_classification_heldout_hostnames']['accuracy']}")
    md.append(f"- **technology detection**: {r['technology_detection']['accuracy']}")
    md.append(f"- **risk ranking**: top-3 overlap with reviewer {r['risk_ranking']['top3_overlap_with_reviewer']}/3; netbanking above uat: {r['risk_ranking']['monotonicity_netbanking_above_uat']}")
    md.append(f"- **continuous monitoring**: all planted changes detected in one cycle: {r['continuous_monitoring']['all_detected']} ({r['continuous_monitoring']['seconds_to_detect']} s)")
    md.append(f"- **evidence integrity**: {r['evidence_integrity']}")
    (ROOT / "eval" / "RESULTS.md").write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
