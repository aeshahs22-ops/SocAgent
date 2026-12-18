"""Independent check of the final-test numbers (D92). No LLM call.

Recomputes every metric of the test report from the run files, the frozen labels, the unified alerts
and the Day A baseline, then compares it with what evaluate.py and evaluate_tiers.py wrote
(metrics.json, tier_metrics.json, tiers.csv, alert by alert). Wilson 95% intervals are computed
here, because evaluate.py does not write them (protocol section 5 asks for them). They are per run
(n = 64 attacks, 65 benign); run-pooled intervals are printed only with a label saying they are too narrow.

On purpose it imports nothing from src/ or scripts/: the tier rule (D78), the process rule (D87) and
the discovery-burst rule (D63) are written again from their decisions. Only the D63 discovery command
list is copied. It reads files and prints; it writes nothing.

    python scripts/verify_test_results.py
"""
import csv, json, math, os, re
from collections import Counter
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "eval", "results")
LABELS = os.path.join(ROOT, "eval", "labels_wazuh_final_test.csv")
UNIFIED = os.path.join(ROOT, "data", "unified", "final_test_v1")
BASELINE = os.path.join(ROOT, "data", "index", "baseline", "day_a.json")
problems = []
# The main intervals are per run (n = 64 attacks, 65 benign). A pooled count over the 3 runs treats
# 3 decisions on the same alert as independent, so its interval is too narrow; it is printed only
# with this label.
RUN_POOLED = "run-pooled (3 runs on the same alerts, NOT alert-level; interval too narrow)"


def check(name, mine, theirs, tol=0.00051):
    ok = (abs(mine - theirs) <= tol) if isinstance(mine, float) or isinstance(theirs, float) else mine == theirs
    if not ok:
        problems.append(f"{name}: recomputed {mine!r}, scripts say {theirs!r}")
    return ok


def wilson(k, n, z=1.959964):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0.0, c - h), 4), round(min(1.0, c + h), 4))


def rate(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100*k/n:.1f}% [95% CI {100*lo:.1f}-{100*hi:.1f}%]"


def truthy(v):
    return str(v).strip().lower() in ("true", "1", "yes")


def flags_of(v):
    return set(x for x in re.split(r"[\s,;]+", str(v or "")) if x)


# ---------- inputs ----------
labels = {}
with open(LABELS, newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        labels[row["alert_id"]] = row
lab_count = Counter(r["true_verdict"] for r in labels.values())
print("labels:", dict(lab_count), "rows", len(labels))

alerts = {}
for fn in os.listdir(UNIFIED):
    if fn.endswith(".json"):
        a = json.load(open(os.path.join(UNIFIED, fn), encoding="utf-8"))
        alerts[a["alert_id"]] = a
print("unified alerts:", len(alerts), "labeled ids missing from unified:", sum(1 for k in labels if k not in alerts))


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return {r["alert_id"]: r for r in csv.DictReader(f)}


def read_jsonl(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                d = json.loads(line)
                out[d["alert_id"]] = d
    return out


def cmdline(a):
    return ((a.get("raw_log") or {}).get("CommandLine") or "")


# ---------- L1 runs (S0, S1) ----------
def l1_metrics(run):
    slim = read_csv(os.path.join(R, run, "decisions_slim.csv"))
    js = read_jsonl(os.path.join(R, run, "decisions.jsonl"))
    # slim vs jsonl agree?
    for aid, s in slim.items():
        d = js.get(aid, {}).get("decision") or {}
        if d and (truthy(s["escalate"]) != bool(d.get("escalate")) or s["verdict"] != d.get("verdict")):
            problems.append(f"{run} {aid}: slim and jsonl disagree")
    if set(slim) != set(labels):
        problems.append(f"{run}: alert set differs from labels ({len(slim)} vs {len(labels)})")
    mal = [a for a in labels if labels[a]["true_verdict"] == "malicious"]
    ben = [a for a in labels if labels[a]["true_verdict"] == "benign"]
    unc = [a for a in labels if labels[a]["true_verdict"] == "uncertain"]
    missed = [a for a in mal if not truthy(slim[a]["escalate"])]
    ben_esc = [a for a in ben if truthy(slim[a]["escalate"])]
    forced = [a for a in ben_esc if slim[a]["verdict"] == "benign" and "high_rule_severity" in flags_of(slim[a]["guardrail_flags"])]
    verdict_ok = sum(1 for a in labels if slim[a]["verdict"] == labels[a]["true_verdict"])
    mitre = sum(1 for a in mal if slim[a]["technique"].strip() == labels[a]["true_technique"].strip())
    sev = sum(1 for a in labels if slim[a]["severity"] == labels[a]["expected_severity"])
    unc_esc = sum(1 for a in unc if truthy(slim[a]["escalate"]))
    cost = sum(float(s["cost_usd"] or 0) for s in slim.values())
    lat = sum(float(s["latency_s"] or 0) for s in slim.values()) / len(slim)
    fails = sum(1 for s in slim.values() if s["error"].strip())
    m = json.load(open(os.path.join(R, run, "metrics.json")))["groups"]["all"]
    check(f"{run} missed", len(missed), m["missed_attacks"])
    check(f"{run} benign escalated", len(ben_esc), m["escalated_false_positives"])
    check(f"{run} verdict accuracy", round(verdict_ok / len(labels), 4), m["verdict_accuracy"])
    check(f"{run} cost", round(cost, 4), round(m["cost_usd_total"], 4))
    check(f"{run} latency", round(lat, 2), round(m["latency_mean_s"], 2), tol=0.01)
    mitre_s = m.get("mitre_exact")
    if mitre_s is not None:
        check(f"{run} mitre exact (over malicious)", round(mitre / len(mal), 4), mitre_s)
    return dict(run=run, missed=len(missed), ben_esc=len(ben_esc), forced=len(forced), verdict_ok=verdict_ok,
                mitre=mitre, sev=sev, unc_esc=unc_esc, cost=cost, lat=lat, fails=fails,
                esc_all=sum(1 for a in labels if truthy(slim[a]["escalate"])), missed_ids=missed, slim=slim)


NM, NB = lab_count["malicious"], lab_count["benign"]
print("\n=== B0 / B1 ===")
b1_missed = [a for a in labels if labels[a]["true_verdict"] == "malicious" and alerts[a]["rule_severity"] not in ("high", "critical")]
b1_ben = [a for a in labels if labels[a]["true_verdict"] == "benign" and alerts[a]["rule_severity"] in ("high", "critical")]
print("B0 missed", rate(0, NM), "| benign escalated", rate(NB, NB))
print("B1 missed", rate(len(b1_missed), NM), "| benign escalated", rate(len(b1_ben), NB))
print("rule severity of malicious:", Counter(alerts[a]["rule_severity"] for a in labels if labels[a]["true_verdict"] == "malicious"))

L1 = {}
for sysname in ("s0", "s1"):
    print(f"\n=== {sysname.upper()} (evaluate.py-level metrics) ===")
    runs = [l1_metrics(f"test_{sysname}_r{i}") for i in (1, 2, 3)]
    L1[sysname] = runs
    for r in runs:
        print(f"{r['run']}: missed {rate(r['missed'], NM)}; benign escalated {rate(r['ben_esc'], NB)} "
              f"(forced by high_rule_severity on model benign: {r['forced']}); verdict acc {r['verdict_ok']}/133 = {100*r['verdict_ok']/133:.1f}%; "
              f"MITRE exact {r['mitre']}/{NM} = {100*r['mitre']/NM:.1f}%; severity acc {100*r['sev']/133:.1f}%; uncertain-labeled escalated {r['unc_esc']}/4; "
              f"escalated {r['esc_all']}/133; failures {r['fails']}; cost ${r['cost']:.4f}; mean latency {r['lat']:.2f}s")
    tm = sum(r["missed"] for r in runs); tb = sum(r["ben_esc"] for r in runs)
    print(f"mean of 3: missed {100*tm/(3*NM):.2f}%; benign escalated {100*tb/(3*NB):.2f}%; "
          f"benign closed {100*(1-tb/(3*NB)):.2f}%; cost total ${sum(r['cost'] for r in runs):.4f}")
    print(f"   {RUN_POOLED}: missed {rate(tm, 3*NM)}; benign escalated {rate(tb, 3*NB)}")
    print("Bars: missed<=10%:", tm / (3 * NM) <= 0.10, "| benign esc<=50%:", tb / (3 * NB) <= 0.50,
          "| beats B1:", tm / (3 * NM) < len(b1_missed) / NM)

# ---------- process rule ----------
print("\n=== Process rule (D87) ===")
PR = {}
for i in (1, 2, 3):
    src, pr = L1["s1"][i - 1]["slim"], read_csv(os.path.join(R, f"test_s1_r{i}_pr", "decisions_slim.csv"))
    PR[i] = pr
    newly = Counter()
    for aid in labels:
        s, p = src[aid], pr[aid]
        expect_esc = truthy(s["escalate"]) or bool(cmdline(alerts[aid]).strip())
        if truthy(p["escalate"]) != expect_esc:
            problems.append(f"pr r{i} {aid}: escalate {p['escalate']} but rule expects {expect_esc}")
        for col in ("verdict", "severity", "technique", "confidence"):
            if s[col] != p[col]:
                problems.append(f"pr r{i} {aid}: {col} changed by the process rule")
        if truthy(p["escalate"]) and not truthy(s["escalate"]):
            newly[labels[aid]["true_verdict"]] += 1
    print(f"r{i}: newly escalated {dict(newly)}")

# ---------- discovery bursts (own parser, D63 text; command list copied from D63/correlation.py) ----------
DISC = {"ipconfig", "netstat", "tasklist", "whoami", "systeminfo", "dir", "arp", "nbtstat", "nltest", "netsh", "ping",
        "ver", "hostname", "route", "tracert", "set", "gpresult", "time", "query", "net group", "net user", "net users",
        "net view", "net localgroup", "net start", "net use", "net accounts", "net time", "net share", "net config",
        "net session", "reg query"}


def base(tok):
    t = tok.strip("\"'").lower().replace("/", "\\").split("\\")[-1]
    return t[:-4] if t.endswith(".exe") else t


def disc_cmds(line):
    out = []
    for seg in re.split(r"&&|\|\||&|\||;", line or ""):
        toks = seg.split()
        while toks and (base(toks[0]) in ("cmd", "powershell", "pwsh") or toks[0][:1] in "/-"):
            toks.pop(0)
        if not toks:
            continue
        name = base(toks[0]); rest = [t.strip("\"'").lower() for t in toks[1:]]
        if name in ("net", "net1", "reg") and rest:
            name = ("reg" if name == "reg" else "net") + " " + rest.pop(0)
        if name in DISC:
            out.append(" ".join([name] + rest))
    return out


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


ev = {}
for a in alerts.values():
    c = disc_cmds(cmdline(a))
    if c and a.get("host"):
        ev.setdefault(a["host"].lower(), []).append((ts(a["timestamp"]), a["alert_id"], c))
burst = set()
for lst in ev.values():
    for t, aid, _ in lst:
        if len({c for u, _, cs in lst if t - timedelta(minutes=5) <= u <= t for c in cs}) >= 5:
            burst.add(aid)
print("\nalerts in a discovery burst (N5 M5, all 151 alerts):", len(burst), "of which labeled:", len(burst & set(labels)))

# ---------- tiers ----------
PROMPT = {"prompt_tag_in_alert", "prompt_tag_in_context", "prompt_tag_in_data"}


def tier(aid, d, rep):
    fl = flags_of(d["guardrail_flags"]) | (flags_of(rep["flags"]) if rep else set())
    if d["error"].strip():
        fl.add("agent_failure")
    urgent = (d["verdict"] == "malicious" or d["severity"] in ("high", "critical")
              or alerts[aid]["rule_severity"] in ("high", "critical") or fl & PROMPT
              or aid in burst or "discovery_burst" in fl or "agent_failure" in fl
              or (rep and rep["error"].strip()))
    if urgent:
        return "urgent"
    if not truthy(d["escalate"]) and d["verdict"] == "benign":
        return "closed"
    if rep and truthy(rep["baseline_checked"]) and rep["recommendation"] == "close":
        return "closed"
    return "review_later"


def tiers_csv(name):
    out = {}
    with open(os.path.join(R, name, "tiers.csv"), newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out[(r["run"], r["alert_id"])] = r
    return out


def tier_report(sysname, pairs, tname):
    print(f"\n=== {sysname} tiers ===")
    theirs = tiers_csv(tname)
    tm = json.load(open(os.path.join(R, tname, "tier_metrics.json")))
    agg = Counter()
    pooled = {}
    closed_attack_sets = []
    for idx, (l1, l1run, reps) in enumerate(pairs):
        t = {aid: tier(aid, l1[aid], reps.get(aid) if reps is not None else None) for aid in labels}
        for aid in labels:
            key = (l1run, aid)
            if key not in theirs:
                problems.append(f"{tname}: {key} missing from tiers.csv")
            elif theirs[key]["tier"] != t[aid]:
                problems.append(f"{tname} {l1run} {aid}: recomputed {t[aid]}, tiers.csv {theirs[key]['tier']}")
        mal = [a for a in labels if labels[a]["true_verdict"] == "malicious"]
        ben = [a for a in labels if labels[a]["true_verdict"] == "benign"]
        hr = [a for a in mal if alerts[a]["rule_severity"] in ("high", "critical")]
        hl = [a for a in mal if labels[a]["expected_severity"] in ("high", "critical")]
        c = dict(
            attacks_closed=(sum(t[a] == "closed" for a in mal), NM),
            benign_closed=(sum(t[a] == "closed" for a in ben), NB),
            attacks_review_later=(sum(t[a] == "review_later" for a in mal), NM),
            attacks_urgent=(sum(t[a] == "urgent" for a in mal), NM),
            high_rule_attacks_urgent=(sum(t[a] == "urgent" for a in hr), len(hr)),
            high_label_attacks_urgent=(sum(t[a] == "urgent" for a in hl), len(hl)),
            urgent_queue=(sum(v == "urgent" for v in t.values()), len(t)),
        )
        ac = sorted(a for a in mal if t[a] == "closed"); closed_attack_sets.append(ac)
        bu = sum(t[a] == "urgent" for a in ben)
        unc = Counter(t[a] for a in labels if labels[a]["true_verdict"] == "uncertain")
        run_m = tm["runs"][idx]
        line = []
        for k, (num, den) in c.items():
            agg[k] += num / den
            pooled[k] = (pooled.get(k, (0, 0))[0] + num, pooled.get(k, (0, 0))[1] + den)
            line.append(f"{k} {rate(num, den)}")
            check(f"{tname} r{idx+1} {k} count", num, run_m[k]["count"])
            check(f"{tname} r{idx+1} {k} wilson lo", wilson(num, den)[0], run_m[k]["wilson95"][0])
            check(f"{tname} r{idx+1} {k} wilson hi", wilson(num, den)[1], run_m[k]["wilson95"][1])
        print(f"{l1run}: " + "; ".join(line))
        no_cmd = [a for a in ac if not cmdline(alerts[a]).strip()]
        reason_closed = Counter(theirs[(l1run, a)]["reasons"] for a in ac)
        bc = c["benign_closed"][0]
        print(f"   attacks closed {ac}; without command line {len(no_cmd)}/{len(ac)}; closed via {dict(reason_closed)}")
        print(f"   benign in urgent {bu}; uncertain-labeled by tier {dict(unc)}; benign closed per attack closed "
              f"{bc/len(ac):.2f}" if ac else "   no attacks closed")
    print("means: " + "; ".join(f"{k} {100*v/3:.2f}%" for k, v in agg.items()))
    print(f"{RUN_POOLED}: " + "; ".join(f"{k} {rate(*v)}" for k, v in pooled.items()))
    for k, v in agg.items():
        check(f"{tname} mean {k}", round(v / 3, 4), tm["means"][k]["mean"])
    return closed_attack_sets


tier_report("S1 (offline, no L2)", [(L1["s1"][i - 1]["slim"], f"test_s1_r{i}", None) for i in (1, 2, 3)], "test_tiers_s1")

# ---------- L2 ----------
print("\n=== L2 ===")
REPS = {}
l2cost = 0.0
for i in (1, 2, 3):
    reps = read_csv(os.path.join(R, f"l2_test_s2_r{i}", "reports_slim.csv"))
    REPS[i] = reps
    esc_pr = {a for a in labels if truthy(PR[i][a]["escalate"])}
    cost = sum(float(r["cost_usd"] or 0) for r in reps.values()); l2cost += cost
    print(f"r{i}: reports {len(reps)}; escalated by L1+rule {len(esc_pr)}; reports cover escalated: {set(reps) >= esc_pr}; "
          f"model close {sum(r['model_recommendation']=='close' for r in reps.values())}; final close "
          f"{sum(r['recommendation']=='close' for r in reps.values())}; baseline_checked all {all(truthy(r['baseline_checked']) for r in reps.values())}; "
          f"errors {sum(1 for r in reps.values() if r['error'].strip())}; cost ${cost:.4f}")
    blk = Counter()
    for r in reps.values():
        if r["model_recommendation"] == "close":
            blk.update(flags_of(r["recommendation_overrides"]))
    print(f"   blocking checks on model closes: {dict(blk)}")
    mc = [a for a, r in reps.items() if r["model_recommendation"] == "close"]
    print(f"   model-close labels: {dict(Counter(labels[a]['true_verdict'] for a in mc if a in labels))}")

tier_report("S2", [(PR[i], f"test_s1_r{i}_pr", REPS[i]) for i in (1, 2, 3)], "test_tiers_s2")

# ---------- baseline match ----------
# loose: same host and image as a baseline activity. exact: also the same command line, parent image
# and rule name (lower case; D78's normalization is not repeated here, so this can only find fewer).
bl = json.load(open(BASELINE, encoding="utf-8"))["activities"]
loose, exact = [], []
for a in alerts.values():
    raw = a.get("raw_log") or {}
    img = (raw.get("Image") or "").lower()
    for b in bl:
        if (a.get("host") or "").lower() == b["host"] and img and img == b["image"]:
            loose.append(a["alert_id"])
            if (cmdline(a).strip().lower() == b["command"] and (raw.get("ParentImage") or "").lower() == b["parent_image"]
                    and (a.get("rule_name") or "").lower() == b["rule_name"]):
                exact.append(a["alert_id"])
print(f"\nbaseline activities {len(bl)}; test alerts with the same host and image: {len(loose)}; exact match: {len(exact)}")
for aid in sorted(exact):
    lab = labels[aid]["true_verdict"] if aid in labels else "unlabeled"
    print(f"   {aid}: {lab}, rule severity {alerts[aid]['rule_severity']}")
tiers_matched = Counter((r["run"], r["alert_id"]) for r in csv.DictReader(open(os.path.join(R, "test_tiers_s2", "tiers.csv"), encoding="utf-8"))
                        if r["baseline_match"] == "True")
check("S2 baseline-matched labeled alerts", sorted({aid for _, aid in tiers_matched}), sorted(a for a in exact if a in labels))

# ---------- spend ----------
s1c = sum(r["cost"] for r in L1["s1"]); s0c = sum(r["cost"] for r in L1["s0"])
print(f"\nspend: S1 ${s1c:.4f}, S0 ${s0c:.4f}, L2 ${l2cost:.4f}, total ${s1c+s0c+l2cost:.4f}")

print("\n=== MISMATCHES ===")
print("\n".join(problems) if problems else "none")
