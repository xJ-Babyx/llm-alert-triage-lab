"""Ground-truth labels and scoring.

Labels live in datasets/labels.csv and are written by hand: one row per alert,
label = malicious or benign. Only labelled rows are scored.
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict

from .config import DATA_DIR, ROOT
from .detect import load_alerts
from .run import verdicts_file
from .verdict import Verdict, suppressed

LABELS = ROOT / "datasets" / "labels.csv"
FIELDS = ["alert_id", "dataset", "rule", "label", "notes", "image", "command_line", "user", "host"]
HINT_FIELDS = {"image": ("Image", "ProcessName", "SourceImage", "NewProcessName"),
               "command_line": ("CommandLine", "ScriptBlockText", "HostApplication"),
               "user": ("User", "SubjectUserName", "TargetUserName", "AccountName"),
               "host": ("Hostname", "Computer")}


def _first(event: dict, keys: tuple[str, ...]) -> str:
    for k in keys:
        if event.get(k):
            return str(event[k])[:300]
    return ""


def read_labels() -> dict[str, dict]:
    if not LABELS.exists():
        return {}
    with LABELS.open(newline="") as fh:
        return {row["alert_id"]: row for row in csv.DictReader(fh)}


def export_for_labelling() -> None:
    """Add any new alerts to labels.csv with an empty label column to fill in."""
    rows = read_labels()
    added = 0
    for alert in load_alerts():
        if alert["alert_id"] in rows:
            continue
        ev = alert["event"]
        rows[alert["alert_id"]] = {
            "alert_id": alert["alert_id"], "dataset": alert["dataset"], "rule": alert["rule"]["title"],
            "label": "", "notes": "", **{k: _first(ev, keys) for k, keys in HINT_FIELDS.items()},
        }
        added += 1
    with LABELS.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for row in sorted(rows.values(), key=lambda r: (r["dataset"], r["rule"], r["alert_id"])):
            writer.writerow({k: row.get(k, "") for k in FIELDS})
    todo = sum(1 for r in rows.values() if not r["label"])
    print(f"  added {added} alerts to {LABELS.relative_to(ROOT)}; {todo} still need a label")


def score(provider: str) -> str:
    labels = {k: v["label"].strip().lower() for k, v in read_labels().items()
              if v["label"].strip().lower() in ("malicious", "benign")}
    path = verdicts_file(provider)
    if not path.exists():
        raise SystemExit(f"No verdicts for {provider}. Run: triage-lab triage --provider {provider}")
    verdicts = {}
    for line in path.open():
        row = json.loads(line)
        verdicts[row["alert_id"]] = row
    scored = [aid for aid in labels if aid in verdicts]
    if not scored:
        raise SystemExit("No alerts are both labelled and triaged yet.")

    mal = [a for a in scored if labels[a] == "malicious"]
    ben = [a for a in scored if labels[a] == "benign"]
    supp = {a for a in scored if suppressed(Verdict(**{k: verdicts[a][k] for k in Verdict.model_fields}))}
    fp_removed = len([a for a in ben if a in supp])
    missed = [a for a in mal if a in supp]
    confusion = Counter((labels[a], verdicts[a]["verdict"]) for a in scored)
    per_rule = defaultdict(lambda: Counter())
    for a in scored:
        r = per_rule[verdicts[a]["rule"]]
        r[labels[a]] += 1
        r["suppressed"] += a in supp
    tokens_in = sum((verdicts[a]["meta"] or {}).get("input_tokens") or 0 for a in scored)
    tokens_out = sum((verdicts[a]["meta"] or {}).get("output_tokens") or 0 for a in scored)
    seconds = sum(verdicts[a]["seconds"] for a in scored)

    pct = lambda n, d: f"{100 * n / d:.1f}%" if d else "n/a"
    lines = [
        f"# Triage results: {provider}",
        "",
        f"Scored alerts: **{len(scored)}** ({len(mal)} malicious, {len(ben)} benign by hand label)",
        "",
        "| Metric | Without triage | With triage |",
        "|---|---|---|",
        f"| Alerts an analyst must review | {len(scored)} | {len(scored) - len(supp)} |",
        f"| False positives in the queue | {len(ben)} | {len(ben) - fp_removed} |",
        f"| False-positive reduction | - | **{pct(fp_removed, len(ben))}** |",
        f"| True positives kept (recall) | 100% | **{pct(len(mal) - len(missed), len(mal))}** |",
        f"| Missed attacks (suppressed malicious) | 0 | **{len(missed)}** |",
        "",
        "Only `benign` verdicts with `high` confidence are suppressed. Everything else stays in the queue.",
        "",
        "## Verdicts against labels",
        "",
        "| Label \\ Verdict | true_positive | needs_review | benign |",
        "|---|---|---|---|",
    ]
    for lab in ("malicious", "benign"):
        lines.append(f"| {lab} | " + " | ".join(str(confusion[(lab, v)]) for v in
                                                 ("true_positive", "needs_review", "benign")) + " |")
    lines += ["", "## By rule", "", "| Rule | Malicious | Benign | Suppressed |", "|---|---|---|---|"]
    for rule, c in sorted(per_rule.items(), key=lambda kv: -(kv[1]["malicious"] + kv[1]["benign"])):
        lines.append(f"| {rule} | {c['malicious']} | {c['benign']} | {c['suppressed']} |")
    if missed:
        lines += ["", "## Missed attacks (fix these first)", ""]
        lines += [f"- `{a}` {verdicts[a]['rule']}: {verdicts[a]['reasoning']}" for a in missed]
    lines += ["", "## Cost and speed", "",
              f"- Input tokens: {tokens_in:,} · output tokens: {tokens_out:,}",
              f"- Mean seconds per alert: {seconds / len(scored):.1f}"]
    report = "\n".join(lines) + "\n"
    out = DATA_DIR / f"report-{provider}.md"
    out.write_text(report)
    print(report)
    print(f"  saved {out}")
    return report
