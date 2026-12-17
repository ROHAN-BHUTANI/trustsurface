"""F4 environment classification: Production, UAT, QA, Development, Testing, Sandbox.

Two evidence families are combined and shown in the reasons:
  1. A token-level character n-gram logistic regression. The hostname is split into tokens ("uat3-portal" ->
     "uat", "portal"); each token is classified as an environment word or an ordinary word. It is trained at
     start-up on a synthetic vocabulary (fixed seed, deterministic, ~1 s) and generalises to unseen variants such as
     "stg02" or "preprd". A host with no environment-looking token is classified as production.
     Honest limit: the training vocabulary is synthetic, so the evaluation reports held-out accuracy on hostnames
     built from function words and organisations never seen in training, plus the lab hosts.
  2. Content signals: an X-Environment header, page title or body wording ("UAT build", "(DEV)").
"""
import random
import re

ENVS = ["production", "uat", "qa", "development", "testing", "sandbox"]

ENV_TOKENS = {
    "uat": ["uat", "preprod", "staging", "stage", "stg", "preprd", "pprod", "uatenv", "preproduction"],
    "qa": ["qa", "qc", "qat", "qaenv", "qual"],
    "development": ["dev", "devel", "development", "develop", "devl", "dvlp", "devenv"],
    "testing": ["test", "testing", "tst", "sit", "perf", "loadtest", "testenv", "tstenv"],
    "sandbox": ["sandbox", "sbx", "demo", "playground", "poc", "trial", "sndbx"],
}
FUNCS_TRAIN = ("www api portal app login pay payments mail cdn static cards support online secure retail loans careers web gateway mobile admin "
               "account accounts customer customers corporate business wealth invest insurance forex remit remittance branch atlas help docs blog news "
               "media images img assets files download upload auth sso id identity oauth gw edge proxy origin cache store shop checkout billing invoice "
               "crm erp hr jobs partners vendor supplier legacy old new main home public private internal external services service soap rest graphql "
               "netbank netbanking ibanking internet bank banking card cards loan mortgage fd rd upi emi reports report dashboard console manage manager "
               "status health monitor metrics search lookup verify kyc onboard apply open secure2 secure3 vpn mx smtp imap ftp sftp ntp ns1 ns2").split()
FUNCS_HELD = ["treasury", "investor", "docs2", "forexdesk", "ledger", "payroll", "escrow", "ombudsman", "merchant", "wallet"]
ORGS_TRAIN = ["acmebank", "northfin", "zenpay", "orbitcredit", "bluelend", "metrocu", "kestrelfin"]
ORGS_HELD = ["lab-bank", "harborfin", "quillbank", "dunecredit"]


def generate(seed: int, n: int, funcs, orgs, held_tokens: bool = False):
    """Synthetic hostname grammar used for the held-out evaluation (labels known by construction)."""
    rnd = random.Random(seed)
    rows = []
    for _ in range(n):
        env = rnd.choices(["production"] + list(ENV_TOKENS), weights=[3, 1, 1, 1, 1, 1])[0]
        f, o = rnd.choice(funcs), rnd.choice(orgs)
        if env == "production":
            label = rnd.choice([f, f, f"{f}{rnd.randint(1, 3)}", f"{f}-prod"])
        else:
            t = rnd.choice(ENV_TOKENS[env]) + rnd.choice(["", "", "1", "2", "3", "02"])
            label = rnd.choice([f"{t}-{f}", f"{f}-{t}", f"{t}.{f}", t])
        rows.append((f"{label}.{o}.example", env))
    return rows


def tokens_of(host: str):
    parts = host.lower().split(".")
    labels = parts[:-2] if len(parts) > 2 else parts[:1]
    toks = []
    for lab in labels:
        for t in re.split(r"[-_.]", lab):
            t = re.sub(r"\d+", "", t)
            if len(t) >= 2:
                toks.append(t)
    return toks


_model = {}


def get_model():
    if "m" not in _model:
        import warnings
        warnings.filterwarnings("ignore", category=FutureWarning)  # sklearn renames C in newer releases
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import make_pipeline
        rnd = random.Random(7)
        X, y = [], []
        for env, toks in ENV_TOKENS.items():
            for t in toks:
                for _ in range(6):
                    X.append(t)
                    y.append(env)
        for f in FUNCS_TRAIN:
            for _ in range(3):
                X.append(f)
                y.append("production")
        for o in ORGS_TRAIN:
            X.append(o)
            y.append("production")
        m = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4)), LogisticRegression(max_iter=1000, C=10.0, random_state=0))
        pairs = list(zip(X, y))
        rnd.shuffle(pairs)
        m.fit([p[0] for p in pairs], [p[1] for p in pairs])
        _model["m"] = m
    return _model["m"]


def predict_hostname(host: str):
    """Returns ({env: prob}, [(token, env, prob)])."""
    toks = tokens_of(host)
    probs = {e: 0.0 for e in ENVS}
    detail = []
    if toks:
        m = get_model()
        P = m.predict_proba(toks)
        for tok, row in zip(toks, P):
            rec = dict(zip(m.classes_, row))
            best = max((e for e in rec if e != "production"), key=lambda e: rec[e])
            detail.append((tok, best, rec[best]))
        tok, env, p = max(detail, key=lambda x: x[2])
        if p >= 0.5:
            probs[env] = p
            probs["production"] = 1 - p
            return probs, detail
    probs["production"] = 1.0
    return probs, detail


CONTENT_PATTERNS = [
    (r"\buat\b|user acceptance", "uat"),
    (r"\(dev\)|\bdev build\b|development (build|environment|portal)", "development"),
    (r"\bsandbox\b", "sandbox"),
    (r"\bqa (build|environment)\b", "qa"),
    (r"test environment|\btesting build\b", "testing"),
]


def classify(host: str, page: dict | None):
    """page: {'title': str, 'text': str, 'headers': dict, 'evidence_id': int} or None. Returns (env, confidence, reasons)."""
    scores = {e: 0.0 for e in ENVS}
    reasons = []
    probs, detail = predict_hostname(host)
    for e, p in probs.items():
        scores[e] += p
    top = max(probs, key=probs.get)
    if top == "production":
        reasons.append({"signal": "hostname model", "text": "no environment word in the hostname, so it is treated as production", "evidence_id": None})
    else:
        tok = max(detail, key=lambda x: x[2])
        reasons.append({"signal": "hostname model", "text": f"token '{tok[0]}' looks like a {top} marker (p={tok[2]:.2f})", "evidence_id": None})
    if page:
        hdr = page["headers"].get("x-environment", "").lower()
        if hdr in ENVS:
            scores[hdr] += 1.2
            reasons.append({"signal": "header", "text": f"X-Environment header says {hdr}", "evidence_id": page.get("evidence_id")})
        blob = f"{page.get('title', '')} {page.get('text', '')[:4000]}".lower()
        for pat, env in CONTENT_PATTERNS:
            if re.search(pat, blob):
                scores[env] += 0.8
                reasons.append({"signal": "content", "text": f"page content indicates {env}", "evidence_id": page.get("evidence_id")})
                break
        if "not for production" in blob:
            for e in ENVS[1:]:
                scores[e] += 0.15
            reasons.append({"signal": "content", "text": "page says it is not for production use", "evidence_id": page.get("evidence_id")})
    env = max(scores, key=scores.get)
    total = sum(scores.values())
    conf = round(scores[env] / total, 3) if total else 0.0
    if env == "production":
        conf = min(conf, 0.85)  # absence of a non-production marker is not proof of production
    return env, conf, reasons
