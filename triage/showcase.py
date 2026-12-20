"""Turn a results folder into a shareable page and a README chart.

    triage-lab showcase results/2026-12-20-claude-opus-5-5

writes site/index.html (a static results explorer, one row per alert) and
docs/img/results.svg (the before/after chart in the README). Both are built
from the saved verdicts and datasets/labels.csv, so they need no API key and
no Elasticsearch.
"""
from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .config import ROOT
from .evaluate import read_labels
from .verdict import Verdict, suppressed

SITE_DIR = ROOT / "site"
CHART = ROOT / "docs" / "img" / "results.svg"
TEMPLATE = Path(__file__).with_name("showcase_template.html")


def load_rows(results_dir: Path) -> list[dict]:
    files = sorted(results_dir.glob("verdicts-*.jsonl"))
    if not files:
        raise SystemExit(f"No verdicts-*.jsonl in {results_dir}")
    labels = read_labels()
    rows = []
    for line in files[0].open():
        v = json.loads(line)
        lab = labels.get(v["alert_id"], {})
        verdict = Verdict(**{k: v[k] for k in Verdict.model_fields})
        rows.append({
            "id": v["alert_id"], "rule": v["rule"], "dataset": v["dataset"],
            "verdict": v["verdict"], "confidence": v["confidence"],
            "suppressed": suppressed(verdict),
            "label": (lab.get("label") or "").strip().lower() or "unlabelled",
            "label_source": lab.get("label_source") or "",
            "label_note": lab.get("notes") or "",
            "reasoning": v["reasoning"], "evidence": v["key_evidence"],
            "technique": v["attack_technique"], "action": v["recommended_action"],
            "image": lab.get("image") or "", "command_line": lab.get("command_line") or "",
            "user": lab.get("user") or "", "host": lab.get("host") or "",
            "model": (v.get("meta") or {}).get("model") or "", "seconds": v.get("seconds"),
        })
    return rows


def summarise(rows: list[dict]) -> dict:
    mal = [r for r in rows if r["label"] == "malicious"]
    ben = [r for r in rows if r["label"] == "benign"]
    supp = [r for r in rows if r["suppressed"]]
    return {
        "alerts": len(rows), "malicious": len(mal), "benign": len(ben),
        "queue_after": len(rows) - len(supp),
        "fp_after": len([r for r in ben if not r["suppressed"]]),
        "tp_after": len([r for r in mal if not r["suppressed"]]),
        "missed": len([r for r in mal if r["suppressed"]]),
        "models": sorted(Counter(r["model"] for r in rows if r["model"])),
        "suggested_labels": sum(r["label_source"] == "suggested" for r in rows),
    }


def chart_svg(s: dict) -> str:
    """Grouped bars, before vs after triage, values labelled on every bar."""
    groups = [("Alerts in the queue", s["alerts"], s["queue_after"]),
              ("False positives", s["benign"], s["fp_after"]),
              ("Real attacks kept", s["malicious"], s["tp_after"])]
    w, h, left, top, plot_h = 720, 370, 40, 100, 200
    base = top + plot_h
    peak = max(max(b, a) for _, b, a in groups)
    slot = (w - 2 * left) / len(groups)
    bar = 64
    colours = {"before": "#9c9c9c", "after": "#257de0"}
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
           'font-family="-apple-system, Segoe UI, Helvetica, Arial, sans-serif" role="img" '
           'aria-label="Alerts before and after LLM triage">',
           f'<rect width="{w}" height="{h}" rx="12" fill="#ffffff"/>',
           f'<text x="{left}" y="34" font-size="18" font-weight="600" fill="#191919">'
           f'{s["alerts"]} Sigma alerts, before and after LLM triage</text>',
           f'<rect x="{left}" y="48" width="12" height="12" rx="2" fill="{colours["before"]}"/>',
           f'<text x="{left + 18}" y="58" font-size="13" fill="#666666">Without triage</text>',
           f'<rect x="{left + 130}" y="48" width="12" height="12" rx="2" fill="{colours["after"]}"/>',
           f'<text x="{left + 148}" y="58" font-size="13" fill="#666666">With triage</text>',
           f'<line x1="{left}" x2="{w - left}" y1="{base}" y2="{base}" stroke="#d0d0d0"/>']
    for i, (name, before, after) in enumerate(groups):
        cx = left + slot * i + slot / 2
        for j, (key, val) in enumerate((("before", before), ("after", after))):
            x = cx - bar - 1 + j * (bar + 2)
            bh = max(plot_h * val / peak, 1)
            y = base - bh
            out.append(f'<path d="M{x:.1f},{base} V{y + 4:.1f} q0,-4 4,-4 H{x + bar - 4:.1f} '
                       f'q4,0 4,4 V{base} Z" fill="{colours[key]}"/>')
            out.append(f'<text x="{x + bar / 2:.1f}" y="{y - 8:.1f}" font-size="15" font-weight="600" '
                       f'text-anchor="middle" fill="#191919">{val}</text>')
        out.append(f'<text x="{cx:.1f}" y="{base + 24}" font-size="14" text-anchor="middle" '
                   f'fill="#191919">{html.escape(name)}</text>')
    fp_cut = 100 * (s["benign"] - s["fp_after"]) / s["benign"] if s["benign"] else 0
    recall = 100 * s["tp_after"] / s["malicious"] if s["malicious"] else 0
    out.append(f'<text x="{left}" y="{h - 18}" font-size="13" fill="#666666">'
               f'{fp_cut:.1f} per cent fewer false positives with {recall:.0f} per cent of attacks kept, '
               f'scored against {"suggested" if s["suggested_labels"] else "reviewed"} labels</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def build(results_dir: str) -> None:
    rdir = Path(results_dir)
    if not rdir.is_absolute():
        rdir = (Path.cwd() / rdir).resolve()
    rows = load_rows(rdir)
    s = summarise(rows)
    payload = json.dumps({"summary": s, "rows": rows, "run": rdir.name}, ensure_ascii=False)
    # Log data is attacker-controlled: keep it inert inside the JSON script tag.
    payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    SITE_DIR.mkdir(exist_ok=True)
    page = TEMPLATE.read_text().replace("__DATA__", payload)
    (SITE_DIR / "index.html").write_text(page)
    CHART.parent.mkdir(parents=True, exist_ok=True)
    CHART.write_text(chart_svg(s))
    print(f"  {len(rows)} alerts -> {SITE_DIR.relative_to(ROOT)}/index.html, {CHART.relative_to(ROOT)}")
