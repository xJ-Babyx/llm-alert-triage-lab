"""Hand review of the suggested labels, one decision per group of alerts.

    triage-lab review-sheet results/2026-12-20-claude-opus-5-5
    triage-lab apply-review data/label-review.xlsx

`review-sheet` groups the alerts by recording, rule and suggested label and
writes a workbook with one row per group, in the order set out in
docs/label-review.md: disagreements with the model first, then the benign
alerts still left in the queue, then the malicious groups, then the rest. Each
row carries the evidence for the group (triggering event, process ancestry and
the same process's other activity) and the recording's documented attack. The
model's verdict is only used to order the rows and flag disagreements, never
shown as evidence.

`apply-review` reads the filled-in workbook back and writes every group marked
Done into datasets/labels.csv as reviewed, with the reviewer's reason in the
notes column. A label on the Alerts sheet overrides its group's decision for
that one alert.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from .config import DATA_DIR, ROOT
from .evaluate import LABEL_RULES, _write_labels, read_labels
from .run import CONTEXTS_FILE
from .verdict import Verdict, suppressed

SHEET = DATA_DIR / "label-review.xlsx"
CATALOG = ROOT / "datasets" / "catalog.yml"

SECTIONS = {
    1: "1. Model disagrees",
    2: "2. Benign, still in queue",
    3: "3. Malicious",
    4: "4. Benign, closed",
}
DECISIONS = ("Confirm", "Change")
STATUSES = ("To do", "Done", "Unsure")

# Fields worth reading for each kind of triggering event, in display order.
KEY_FIELDS = {
    "1": ("Hostname", "User", "Image", "CommandLine", "ParentImage", "IntegrityLevel"),
    "7": ("Hostname", "Image", "ImageLoaded"),
    "10": ("Hostname", "SourceImage", "TargetImage", "GrantedAccess"),
    "11": ("Hostname", "Image", "TargetFilename"),
    "12": ("Hostname", "Image", "EventTypeOrignal", "TargetObject"),
    "13": ("Hostname", "Image", "TargetObject", "Details"),
    "4103": ("Hostname", "AccountName", "Host Application", "Payload"),
    "4104": ("Hostname", "AccountName", "Path", "ScriptBlockText"),
    "4624": ("Hostname", "TargetUserName", "IpAddress", "LogonType", "AuthenticationPackageName"),
    "4656": ("Hostname", "SubjectUserName", "ProcessName", "ObjectName", "AccessMask"),
    "4663": ("Hostname", "SubjectUserName", "ProcessName", "ObjectName", "AccessMask"),
    "4697": ("Hostname", "SubjectUserName", "ServiceName", "ServiceFileName", "ServiceAccount"),
}
EVENT_NAMES = {
    "1": "process created", "3": "network connection", "5": "process ended", "7": "image loaded",
    "10": "process access", "11": "file created", "12": "registry key created or deleted",
    "13": "registry value set", "17": "pipe created", "18": "pipe connected",
    "4103": "PowerShell module logging", "4104": "PowerShell script block", "4624": "logon",
    "4656": "handle requested", "4663": "object accessed", "4697": "service installed",
}


def _short(value, n: int = 160) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= n else text[: n - 3] + "..."


def _exe(path: str) -> str:
    return str(path).replace("/", "\\").rsplit("\\", 1)[-1] if path else "?"


def _context_info(event: dict, name: str) -> str:
    for line in str(event.get("ContextInfo", "")).splitlines():
        key, _, value = line.strip().partition("=")
        if key.strip() == name:
            return value.strip()
    return ""


def key_fields(event: dict) -> dict[str, str]:
    eid = str(event.get("EventID", ""))
    out = {"Event": f"{eid} {EVENT_NAMES.get(eid, '')}".strip()}
    for field in KEY_FIELDS.get(eid, ("Hostname", "Image", "User")):
        value = _context_info(event, field) if field == "Host Application" else event.get(field)
        if value not in (None, "", "-"):
            out[field] = _short(value, 220 if field in ("CommandLine", "Payload", "ScriptBlockText") else 160)
    return out


def ancestry_text(chain: list[dict]) -> str:
    """Oldest process first, the alert's own process last."""
    if not chain:
        return "No Sysmon process record (Security or PowerShell log event)"
    parts = [f"{_exe(p.get('Image'))} [{p.get('User', '?')}]" for p in reversed(chain)]
    own = chain[0]
    if own.get("ParentImage") and len(chain) == 1:
        parts.insert(0, _exe(own["ParentImage"]))
    text = " > ".join(parts)
    if own.get("CommandLine"):
        text += f"\nCommand line: {_short(own['CommandLine'], 200)}"
    return text


def activity_text(events: list[dict]) -> str:
    if not events:
        return "None recorded"
    counts = Counter(str(e.get("EventID")) for e in events)
    lines = [", ".join(f"{n} x {EVENT_NAMES.get(k, 'event ' + k)}" for k, n in counts.most_common())]
    for e in events:
        eid = str(e.get("EventID"))
        if eid == "1":
            lines.append(f"Started {_exe(e.get('Image'))}: {_short(e.get('CommandLine', ''), 120)}")
        elif eid == "3":
            lines.append(f"Connected to {e.get('DestinationIp')}:{e.get('DestinationPort')}")
        elif eid in ("12", "13"):
            lines.append(f"Registry {e.get('TargetObject')}" + (f" = {_short(e['Details'], 60)}"
                                                                if e.get("Details") else ""))
        elif eid == "11":
            lines.append(f"Wrote {e.get('TargetFilename')}")
        elif eid in ("17", "18"):
            lines.append(f"Pipe {e.get('PipeName')}")
    loads = [_exe(e.get("ImageLoaded")) for e in events if str(e.get("EventID")) == "7"]
    if loads:
        lines.append("Loaded " + ", ".join(dict.fromkeys(loads)))
    return "\n".join(dict.fromkeys(lines))


def _summarise_values(dicts: list[dict[str, str]]) -> str:
    """One line per field: the value if every alert shares it, else the spread."""
    fields = list(dict.fromkeys(k for d in dicts for k in d))
    lines = []
    for f in fields:
        values = Counter(d.get(f, "(none)") for d in dicts)
        if len(values) == 1:
            lines.append(f"{f}: {next(iter(values))}")
        else:
            top = "; ".join(f"{v} ({n})" for v, n in values.most_common(3))
            more = f"; +{len(values) - 3} more" if len(values) > 3 else ""
            lines.append(f"{f}: {len(values)} different. {top}{more}")
    return "\n".join(lines)


def _summarise_texts(texts: list[str]) -> str:
    counts = Counter(texts)
    if len(counts) == 1:
        return texts[0]
    top, n = counts.most_common(1)[0]
    return f"{len(counts)} variants across the group. Most common ({n} of {len(texts)}):\n{top}"


def documented_attacks() -> dict[str, str]:
    catalog = {d["name"]: d for d in yaml.safe_load(CATALOG.read_text())["datasets"]}
    rules = yaml.safe_load(LABEL_RULES.read_text())["rules"]
    out = {}
    for name, d in catalog.items():
        detail = next((r["reason"] for r in rules if r.get("dataset") == name and "rule" not in r
                       and "where" not in r), "")
        out[name] = " ".join(f"{d.get('summary', '')} ({', '.join(d.get('attack', []))}). {detail}".split())
    return out


def _reason(note: str, attack: str) -> str:
    return "Part of the documented attack (see that column)." if note and note in attack else note


def _timestamp(alert_ctx: dict) -> str:
    ev = alert_ctx["context"]["triggering_event"]
    return str(ev.get("@timestamp") or ev.get("UtcTime") or "")


def build_groups(results_dir: Path) -> list[dict]:
    files = sorted(Path(results_dir).glob("verdicts-*.jsonl"))
    if not files:
        raise SystemExit(f"No verdicts-*.jsonl in {results_dir}")
    if not CONTEXTS_FILE.exists():
        raise SystemExit(f"No {CONTEXTS_FILE}. Run: triage-lab export-contexts")
    verdicts = {v["alert_id"]: v for v in map(json.loads, files[0].open())}
    contexts = {c["alert_id"]: c for c in map(json.loads, CONTEXTS_FILE.open())}
    labels = read_labels()
    attacks = documented_attacks()

    def section(aid: str) -> int:
        label = labels[aid]["label"].strip().lower()
        v = verdicts[aid]
        closed = suppressed(Verdict(**{k: v[k] for k in Verdict.model_fields}))
        if (label, v["verdict"]) in (("malicious", "benign"), ("benign", "true_positive")):
            return 1
        if label == "benign" and not closed:
            return 2
        return 3 if label == "malicious" else 4

    buckets: dict[tuple, list[str]] = defaultdict(list)
    for aid, row in labels.items():
        if aid not in verdicts or aid not in contexts:
            continue
        buckets[(section(aid), row["dataset"], row["rule"], row["label"].strip().lower())].append(aid)

    # Within a section, the lateral-movement logons and the biggest groups come first.
    def order(item):
        (sec, dataset, rule, _), ids = item
        return (sec, "SMB Logon" not in rule, -len(ids), dataset, rule)

    groups = []
    for n, (key, ids) in enumerate(sorted(buckets.items(), key=order), start=1):
        sec, dataset, rule, label = key
        ids.sort(key=lambda a: _timestamp(contexts[a]))
        ctxs = [contexts[a]["context"] for a in ids]
        times = [_timestamp(contexts[a]) for a in ids]
        groups.append({
            "group": f"G{n:02d}", "section": SECTIONS[sec], "dataset": dataset, "rule": rule,
            "alerts": ids, "label": label,
            "flag": "Model verdict differs from this label" if sec == 1 else "",
            "time": times[0] if len(set(times)) == 1 else f"{times[0]} to {times[-1]}",
            "trigger": _summarise_values([key_fields(c["triggering_event"]) for c in ctxs]),
            "ancestry": _summarise_texts([ancestry_text(c["process_ancestry"]) for c in ctxs]),
            "activity": _summarise_texts([activity_text(c["same_process_events"]) for c in ctxs]),
            "attack": attacks.get(dataset, ""),
            "reason": _reason(labels[ids[0]]["notes"], attacks.get(dataset, "")),
            "examples": "\n".join(ids[:2]) + (f"\n(+{len(ids) - 2} more on the Alerts sheet)" if len(ids) > 2 else ""),
            "contexts": ctxs, "times": times,
        })
    return groups


GROUP_COLUMNS = [  # (header, width, key)
    ("Group", 7, "group"), ("Order", 16, "section"), ("Recording", 18, "dataset"), ("Rule", 30, "rule"),
    ("Alerts", 7, "count"), ("Suggested label", 11, "label"), ("Flag", 16, "flag"),
    ("Triggering event", 60, "trigger"), ("Process ancestry", 45, "ancestry"),
    ("Same process, other activity", 45, "activity"), ("Documented attack", 45, "attack"),
    ("Why it was labelled this way", 45, "reason"), ("Example alerts", 19, "examples"), ("Time (UTC)", 22, "time"),
    ("Decision", 11, None), ("Reason", 40, None), ("Status", 9, None),
]
ALERT_COLUMNS = [
    ("Group", 7), ("Alert ID", 18), ("Recording", 18), ("Rule", 30), ("Suggested label", 11), ("Time (UTC)", 22),
    ("Triggering event", 60), ("Process ancestry", 45), ("Same process, other activity", 45),
    ("Override label", 11), ("Override reason", 35),
]

HELP = [
    "How to use this sheet",
    "",
    "Each row on the Review sheet is a group of alerts from the same recording and Sigma rule with the same "
    "suggested label. Work top to bottom. The order follows docs/label-review.md.",
    "1. Model disagrees: the model's verdict differs from the suggested label. These can move the score.",
    "2. Benign, still in queue: benign alerts the model did not close. Check each really is benign.",
    "3. Malicious: check the alerts really belong to the attack and are not background noise from the same "
    "recording. Open one or two example alerts on the Alerts sheet.",
    "4. Benign, closed: a quick skim.",
    "",
    "For each group:",
    "Decision: Confirm keeps the suggested label. Change flips it (malicious to benign or the other way).",
    "Reason: the evidence your decision rests on. Needed for Change. Left blank on Confirm, the existing "
    "reason is kept.",
    "Status: set to Done when decided. Unsure rows are skipped and stay suggested.",
    "",
    "If one alert in a group is different, give it its own label and reason in the Override columns on the "
    "Alerts sheet. It wins over the group decision for that alert only.",
    "",
    "Decide from the evidence and the documented attack, never from the model's verdict.",
    "",
    "When finished: triage-lab apply-review <this file>, then triage-lab score.",
]


def write_sheet(results_dir: str, out: str | None = None) -> Path:
    from openpyxl import Workbook
    from openpyxl.formatting.rule import FormulaRule
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation

    groups = build_groups(Path(results_dir))
    out_path = Path(out) if out else SHEET
    out_path.parent.mkdir(parents=True, exist_ok=True)

    wb = Workbook()
    help_ws = wb.active
    help_ws.title = "How to use"
    for i, line in enumerate(HELP, start=1):
        help_ws.cell(i, 1, line).alignment = Alignment(wrap_text=True, vertical="top")
    help_ws["A1"].font = Font(bold=True, size=14)
    help_ws.column_dimensions["A"].width = 110

    head_fill = PatternFill("solid", fgColor="1F3A5F")
    head_font = Font(bold=True, color="FFFFFF")
    input_fill = PatternFill("solid", fgColor="FFF8DC")
    section_fills = {SECTIONS[1]: "F8D7DA", SECTIONS[2]: "FFE8CC", SECTIONS[3]: "E2EFDA", SECTIONS[4]: "EDEDED"}
    wrap = Alignment(wrap_text=True, vertical="top")

    ws = wb.create_sheet("Review")
    ws.append([c[0] for c in GROUP_COLUMNS])
    for g in groups:
        row = []
        for _, _, key in GROUP_COLUMNS:
            row.append(len(g["alerts"]) if key == "count" else (g[key] if key else None))
        row[-1] = "To do"
        ws.append(row)
    n_rows = len(groups) + 1
    dec_col, reason_col, status_col = (len(GROUP_COLUMNS) - 2, len(GROUP_COLUMNS) - 1, len(GROUP_COLUMNS))
    letter = ws.cell(1, dec_col).column_letter
    reason_letter = ws.cell(1, reason_col).column_letter
    status_letter = ws.cell(1, status_col).column_letter

    for i, (_, width, _) in enumerate(GROUP_COLUMNS, start=1):
        ws.column_dimensions[ws.cell(1, i).column_letter].width = width
        head = ws.cell(1, i)
        head.fill, head.font, head.alignment = head_fill, head_font, wrap
    for r in range(2, n_rows + 1):
        fill = PatternFill("solid", fgColor=section_fills[ws.cell(r, 2).value])
        for c in range(1, len(GROUP_COLUMNS) + 1):
            cell = ws.cell(r, c)
            cell.alignment = wrap
            cell.fill = input_fill if c >= dec_col else fill
        lines = max(str(ws.cell(r, c).value or "").count("\n") + 1 + len(str(ws.cell(r, c).value or "")) // 60
                    for c in range(8, 13))
        ws.row_dimensions[r].height = min(15 * lines, 300)
    ws.freeze_panes = "E2"
    ws.auto_filter.ref = f"A1:{status_letter}{n_rows}"

    dv_dec = DataValidation(type="list", formula1='"' + ",".join(DECISIONS) + '"', allow_blank=True)
    dv_status = DataValidation(type="list", formula1='"' + ",".join(STATUSES) + '"', allow_blank=True)
    ws.add_data_validation(dv_dec)
    ws.add_data_validation(dv_status)
    dv_dec.add(f"{letter}2:{letter}{n_rows}")
    dv_status.add(f"{status_letter}2:{status_letter}{n_rows}")
    ws.conditional_formatting.add(
        f"{reason_letter}2:{reason_letter}{n_rows}",
        FormulaRule(formula=[f'AND(${letter}2="Change",${reason_letter}2="")'],
                    fill=PatternFill("solid", fgColor="F4B183")))
    ws.conditional_formatting.add(
        f"A2:{status_letter}{n_rows}",
        FormulaRule(formula=[f'${status_letter}2="Done"'], font=Font(color="7F7F7F")))

    alerts_ws = wb.create_sheet("Alerts")
    alerts_ws.append([c[0] for c in ALERT_COLUMNS])
    for g in groups:
        for aid, ctx, t in zip(g["alerts"], g["contexts"], g["times"], strict=True):
            alerts_ws.append([g["group"], aid, g["dataset"], g["rule"], g["label"], t,
                              "\n".join(f"{k}: {v}" for k, v in key_fields(ctx["triggering_event"]).items()),
                              ancestry_text(ctx["process_ancestry"]), activity_text(ctx["same_process_events"]),
                              None, None])
    n_alerts = alerts_ws.max_row
    for i, (_, width) in enumerate(ALERT_COLUMNS, start=1):
        alerts_ws.column_dimensions[alerts_ws.cell(1, i).column_letter].width = width
        head = alerts_ws.cell(1, i)
        head.fill, head.font, head.alignment = head_fill, head_font, wrap
    for r in range(2, n_alerts + 1):
        for c in range(1, len(ALERT_COLUMNS) + 1):
            alerts_ws.cell(r, c).alignment = wrap
        for c in (10, 11):
            alerts_ws.cell(r, c).fill = input_fill
        alerts_ws.row_dimensions[r].height = 90
    dv_label = DataValidation(type="list", formula1='"malicious,benign"', allow_blank=True)
    alerts_ws.add_data_validation(dv_label)
    dv_label.add(f"J2:J{n_alerts}")
    alerts_ws.freeze_panes = "C2"
    alerts_ws.auto_filter.ref = f"A1:K{n_alerts}"

    progress = wb.create_sheet("Progress")
    progress.append(["Groups", "Done", "Unsure", "To do", "Alerts in Done groups", "Changes"])
    rng = f"Review!${status_letter}$2:${status_letter}${n_rows}"
    progress.append([
        len(groups), f'=COUNTIF({rng},"Done")', f'=COUNTIF({rng},"Unsure")',
        f'={len(groups)}-B2-C2', f'=SUMIF({rng},"Done",Review!$E$2:$E${n_rows})',
        f'=COUNTIFS({rng},"Done",Review!${letter}$2:${letter}${n_rows},"Change")',
    ])
    for c in range(1, 7):
        progress.cell(1, c).font = Font(bold=True)
        progress.column_dimensions[progress.cell(1, c).column_letter].width = 20

    wb.save(out_path)
    counts = Counter(g["section"] for g in groups)
    print(f"  wrote {out_path} with {len(groups)} groups covering {sum(len(g['alerts']) for g in groups)} alerts")
    for sec in SECTIONS.values():
        n = sum(len(g["alerts"]) for g in groups if g["section"] == sec)
        print(f"    {sec}: {counts[sec]} groups, {n} alerts")
    return out_path


def _flip(label: str) -> str:
    return {"malicious": "benign", "benign": "malicious"}[label]


def read_decisions(path: str) -> dict[str, tuple[str, str]]:
    """Map alert_id to (label, reason) for every alert in a group marked Done."""
    from openpyxl import load_workbook

    wb = load_workbook(path, data_only=True)
    ws, alerts_ws = wb["Review"], wb["Alerts"]
    head = [c.value for c in ws[1]]
    col = {name: head.index(name) for name in ("Group", "Suggested label", "Decision", "Reason", "Status")}
    groups, problems = {}, []
    for row in ws.iter_rows(min_row=2, values_only=True):
        if not row[col["Group"]]:
            continue
        status = str(row[col["Status"]] or "").strip()
        decision = str(row[col["Decision"]] or "").strip().capitalize()
        reason = " ".join(str(row[col["Reason"]] or "").split())
        if status != "Done":
            continue
        if decision not in DECISIONS:
            problems.append(f"{row[col['Group']]}: marked Done without a Decision")
            continue
        if decision == "Change" and not reason:
            problems.append(f"{row[col['Group']]}: Change needs a Reason")
            continue
        label = str(row[col["Suggested label"]]).strip().lower()
        groups[row[col["Group"]]] = (_flip(label) if decision == "Change" else label, reason, decision)

    out = {}
    for row in alerts_ws.iter_rows(min_row=2, values_only=True):
        group, aid, override, override_reason = row[0], row[1], row[9], row[10]
        if group not in groups:
            continue
        label, reason, decision = groups[group]
        override = str(override or "").strip().lower()
        if override:
            if override not in ("malicious", "benign"):
                problems.append(f"{aid}: override label must be malicious or benign")
                continue
            label, reason = override, " ".join(str(override_reason or "").split()) or reason
        out[aid] = (label, reason)
    if problems:
        raise SystemExit("Fix these rows first:\n  " + "\n  ".join(problems))
    return out


def apply_review(path: str, dry_run: bool = False) -> None:
    decisions = read_decisions(path)
    rows = read_labels()
    changed, confirmed, unknown = [], 0, []
    for aid, (label, reason) in decisions.items():
        row = rows.get(aid)
        if row is None:
            unknown.append(aid)
            continue
        old = row["label"].strip().lower()
        if label != old:
            changed.append((aid, row["dataset"], row["rule"], old, label))
        else:
            confirmed += 1
        row["label"] = label
        row["label_source"] = "reviewed"
        if reason:
            row["notes"] = reason
    if unknown:
        raise SystemExit(f"{len(unknown)} alerts in the sheet are not in labels.csv, for example {unknown[0]}")
    if not dry_run:
        _write_labels(rows)
    todo = sum(1 for r in rows.values() if r.get("label_source") != "reviewed")
    print(f"  {'would mark' if dry_run else 'marked'} {len(decisions)} alerts as reviewed: "
          f"{confirmed} confirmed, {len(changed)} changed. {todo} rows still suggested.")
    for aid, dataset, rule, old, new in changed:
        print(f"    {aid}  {dataset} | {rule}: {old} -> {new}")
