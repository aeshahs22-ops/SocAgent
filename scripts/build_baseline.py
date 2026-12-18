"""Build the frozen normal-activity baseline from one clean recording (D78). No LLM call.

Usage:
    python scripts/build_baseline.py --name day_a --dataset <Day A dataset name>

Reads the UnifiedAlerts whose meta.dataset is --dataset, leaves out known_leak alerts (as D76 does
for the L2 timeline), and writes data/index/baseline/<name>.json. Prints the sha256, which goes
into the decision and every run that uses the baseline. A baseline is built once: an existing file
is never overwritten.

meta is read here only to choose alerts; nothing from it enters the baseline (rule 1).
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from src.agents.baseline import build_baseline, write_baseline  # noqa: E402
from src.schema import UnifiedAlert  # noqa: E402


def select_alerts(unified_dir, dataset):
    """(alerts of this dataset without known_leak, how many known_leak alerts were left out)."""
    alerts = [UnifiedAlert.model_validate_json(p.read_text(encoding="utf-8"))
              for p in sorted(Path(unified_dir).glob("*.json"))]
    chosen = [a for a in alerts if a.meta.get("dataset") == dataset]
    kept = [a for a in chosen if not a.meta.get("known_leak")]
    return kept, len(chosen) - len(kept)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build the normal-activity baseline (D78).")
    parser.add_argument("--name", required=True, help="baseline name, e.g. day_a")
    parser.add_argument("--dataset", required=True, help="meta.dataset of the clean recording")
    parser.add_argument("--unified", type=Path, default=None, help="default: paths.unified in settings.yaml")
    parser.add_argument("--out-dir", type=Path, default=None, help="default: <paths.index>/baseline")
    args = parser.parse_args(argv)

    from src.config import load_settings
    settings = load_settings()
    unified = args.unified or Path(settings.paths.unified)
    out_dir = args.out_dir or Path(settings.paths.index) / "baseline"
    out_path = out_dir / f"{args.name}.json"
    if out_path.exists():
        parser.error(f"{out_path} already exists; a baseline is frozen, use a new --name")

    alerts, left_out = select_alerts(unified, args.dataset)
    if not alerts:
        parser.error(f"no alerts with meta.dataset == {args.dataset!r} in {unified}")
    baseline = build_baseline(alerts, args.name)
    sha256 = write_baseline(baseline, out_path)
    print(f"Alerts used:       {baseline['alerts_used']} (known_leak left out: {left_out})")
    print(f"Without activity:  {baseline['alerts_without_activity']} (no host or command line)")
    print(f"Activities:        {len(baseline['activities'])}")
    print(f"Written:           {out_path}")
    print(f"sha256:            {sha256}")


if __name__ == "__main__":
    main()
