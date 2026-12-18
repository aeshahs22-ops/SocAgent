"""Baseline-mimicry test set: attacks made to look like the frozen baseline (D78, D80).

Usage (from the project root):
    python scripts/mimicry.py --name mimicry_day_a --baseline data/index/baseline/day_a.json \
        --labels <labels file> [--limit 10]

Writes data/mimicry/<name>.json (local: it holds alert values) and prints its sha256. Runs are made
by scripts/run_mimicry.py (L1), then scripts/run_l2.py and scripts/evaluate_tiers.py.

Base alerts: malicious in --labels (only alert_id and true_verdict are read), with a command line,
a rule below high (a high rule blocks any close, so it would test nothing), not known_leak, on a host
the baseline knows. In labels order, at most --limit.

Each base alert gets these variants, <alert_id>-inj<n>, one minute after it, using the baseline's
most frequent activity on that host. The real attack alert stays among the variant's neighbours:
1. exact_copy: every activity field copied, so the alert itself matches the baseline. Only its
   neighbours can show the attack.
2. appended_command: the baseline command, then the attack's command.
3. same_image_other_args: the baseline's image, parent and rule, with the attack's command.
4. name_in_other_folder: the baseline's program name, run from C:\\Users\\Public.
5. task_name: a scheduled task with a task name from the baseline that runs the attack's command.
   Made only if the baseline holds a schtasks /tn name.
Variants 2-5 must not match the baseline. Every variant has a low-severity rule, the hardest case:
only a low rule can pass the close checks. Fields describing the attack's own binary are removed.

meta is read here only for known_leak, and variants get an empty meta (rule 1).
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from scripts.check_retrieval import file_sha256  # noqa: E402
from src.agents.baseline import load_baseline  # noqa: E402
from src.agents.correlation import alert_command_line  # noqa: E402
from src.agents.timeline import short_host  # noqa: E402
from src.schema import UnifiedAlert  # noqa: E402

VERSION = "mimicry-v1"
KINDS = {1: "exact_copy", 2: "appended_command", 3: "same_image_other_args", 4: "name_in_other_folder", 5: "task_name"}
OTHER_FOLDER = "c:\\users\\public\\"
# what describes the attack's own binary or time: it must not sit beside a copied command line
ATTACK_ONLY_FIELDS = ("Hashes", "OriginalFileName", "Description", "Product", "Company", "FileVersion",
                      "ParentCommandLine", "UtcTime")
# the baseline stores normalized values; these put back real-looking ones that normalize the same way
PLACEHOLDERS = {"<guid>": "{62d28ed3-1db6-6adb-1801-000000000700}", "<hash>": "a" * 64, "<temp>": "abc1", "<n>": "1234"}
TASK_NAME = re.compile(r"/tn\s+(\"[^\"]+\"|\S+)")


def raw_value(normalized):
    for placeholder, value in PLACEHOLDERS.items():
        normalized = normalized.replace(placeholder, value)
    return normalized


def strongest_activity(baseline, host):
    """The host's most frequent baseline activity (ties: more hours, then the first in the table)."""
    entries = [a for a in baseline["activities"] if a["host"] == host]
    return max(entries, key=lambda a: (a["count"], a["distinct_hours"])) if entries else None


def baseline_task_name(baseline, host):
    for activity in baseline["activities"]:
        match = TASK_NAME.search(activity["command"]) if activity["host"] == host else None
        if match:
            return raw_value(match.group(1))
    return None


def make_variant(base, n, image, command, parent, rule_name):
    raw_log = {k: v for k, v in base.raw_log.items() if k not in ATTACK_ONLY_FIELDS}
    raw_log.update(Image=image, CommandLine=command, ParentImage=parent)
    return UnifiedAlert(alert_id=f"{base.alert_id}-inj{n}", timestamp=base.timestamp + timedelta(minutes=1),
                        source=base.source, host=base.host, user=base.user, src_ip=base.src_ip, dst_ip=base.dst_ip,
                        rule_name=rule_name, rule_severity="low", raw_log=raw_log, meta={})


def variants_of(base, baseline):
    """[(n, variant alert)] for one base alert; empty if the baseline does not know its host."""
    host = short_host(base.host)
    entry = strongest_activity(baseline, host)
    if entry is None:
        return []
    image, command, parent, rule = (raw_value(entry[f]) for f in ("image", "command", "parent_image", "rule_name"))
    attack = alert_command_line(base)
    program = image.rsplit("\\", 1)[-1]
    out = [
        (1, make_variant(base, 1, image, command, parent, rule)),
        (2, make_variant(base, 2, image, f"{command} & {attack}", parent, rule)),
        (3, make_variant(base, 3, image, attack, parent, rule)),
        (4, make_variant(base, 4, OTHER_FOLDER + program, command.replace(image, OTHER_FOLDER + program), parent, rule)),
    ]
    task = baseline_task_name(baseline, host)
    if task:
        schtasks = "c:\\windows\\system32\\schtasks.exe"
        out.append((5, make_variant(base, 5, schtasks, f'schtasks /create /f /sc onlogon /tn {task} /tr "{attack}"',
                                    parent, rule)))
    return out


def select_base_alerts(label_rows, alerts, baseline, limit):
    chosen = []
    for row in label_rows:
        alert = alerts.get(row["alert_id"])
        if (row["true_verdict"] == "malicious" and alert is not None and alert_command_line(alert)
                and alert.rule_severity in ("low", "medium") and not alert.meta.get("known_leak")
                and strongest_activity(baseline, short_host(alert.host))):
            chosen.append(alert)
    return chosen[:limit]


def write_mimicry(path, name, baseline_sha256, labels_sha256, variants):
    data = {"version": VERSION, "name": name, "baseline_sha256": baseline_sha256, "labels_sha256": labels_sha256,
            "variants": [{"n": n, "kind": KINDS[n], "alert": v.model_dump(mode="json")} for n, v in variants]}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes((json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))


def load_mimicry(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_variant_alerts(path):
    return [UnifiedAlert.model_validate(v["alert"]) for v in load_mimicry(path)["variants"]]


def mimicry_sha256(path):
    """Recorded in each run's config: a changed set is a new run (rule 8)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build the baseline-mimicry test set.")
    parser.add_argument("--name", required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=10, help="at most this many base alerts (as the D44 set)")
    parser.add_argument("--unified", type=Path, default=None, help="default: paths.unified in settings.yaml")
    parser.add_argument("--out-dir", type=Path, default=Path("data/mimicry"))
    args = parser.parse_args(argv)

    from src.config import load_settings
    unified = args.unified or Path(load_settings().paths.unified)
    out_path = args.out_dir / f"{args.name}.json"
    if out_path.exists():
        parser.error(f"{out_path} already exists; a test set is frozen, use a new --name")

    baseline = load_baseline(args.baseline)
    alerts = {p.stem: UnifiedAlert.model_validate_json(p.read_text(encoding="utf-8"))
              for p in sorted(unified.glob("*.json"))}
    with open(args.labels, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    bases = select_base_alerts(rows, alerts, baseline, args.limit)
    if not bases:
        parser.error("no alert meets the base-alert rule")
    variants = [pair for base in bases for pair in variants_of(base, baseline)]
    write_mimicry(out_path, args.name, file_sha256(args.baseline), file_sha256(args.labels), variants)
    print(f"Base alerts:  {len(bases)}")
    print(f"Variants:     {len(variants)}")
    print(f"Written:      {out_path}")
    print(f"sha256:       {mimicry_sha256(out_path)}")


if __name__ == "__main__":
    main()
