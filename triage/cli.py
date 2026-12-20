"""Command line entry point: triage-lab <command>."""
from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(prog="triage-lab", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ingest", help="download public datasets and replay them into Elasticsearch")
    p.add_argument("datasets", nargs="*", help="dataset names from datasets/catalog.yml (default: all)")
    p.add_argument("--recreate", action="store_true", help="delete and rebuild the events index")

    sub.add_parser("build-rules", help="fetch pinned SigmaHQ rules and compile them to Lucene")

    p = sub.add_parser("detect", help="run compiled rules over the events and write alerts")
    p.add_argument("--max-per-rule", type=int, default=50)

    p = sub.add_parser("triage", help="send each alert to the model and record a verdict")
    p.add_argument("--provider", choices=["anthropic", "ollama"])
    p.add_argument("--limit", type=int, help="only triage the first N untriaged alerts")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--fresh", action="store_true", help="ignore earlier verdicts and start over")
    p.add_argument("--offline", action="store_true",
                   help="read evidence from data/contexts.jsonl instead of Elasticsearch")

    sub.add_parser("export-contexts", help="save evidence bundles so triage can run without Elasticsearch")

    sub.add_parser("label", help="add new alerts to datasets/labels.csv for hand labelling")

    sub.add_parser("prelabel", help="fill suggested labels from datasets/labelling_rules.yml")

    p = sub.add_parser("review-sheet", help="write the label review workbook, one row per group of alerts")
    p.add_argument("results", help="for example results/2026-12-20-claude-opus-5-5")
    p.add_argument("--out", help="default: data/label-review.xlsx")

    p = sub.add_parser("apply-review", help="write decisions from a filled-in review workbook to labels.csv")
    p.add_argument("sheet", help="the filled-in .xlsx")
    p.add_argument("--dry-run", action="store_true", help="show what would change without writing")

    p = sub.add_parser("score", help="score verdicts against the labels and write a report")
    p.add_argument("--provider", default=None)

    p = sub.add_parser("showcase", help="build the static results page and README chart from a results folder")
    p.add_argument("results", help="for example results/2026-12-20-claude-opus-5-5")

    args = parser.parse_args()
    if args.cmd == "ingest":
        from .ingest import ingest
        ingest(args.datasets, recreate=args.recreate)
    elif args.cmd == "build-rules":
        from .rules import build
        build()
    elif args.cmd == "detect":
        from .detect import detect
        detect(max_per_rule=args.max_per_rule)
    elif args.cmd == "triage":
        from .run import run
        run(args.provider, limit=args.limit, workers=args.workers, resume=not args.fresh,
            offline=args.offline)
    elif args.cmd == "export-contexts":
        from .run import export_contexts
        export_contexts()
    elif args.cmd == "label":
        from .evaluate import export_for_labelling
        export_for_labelling()
    elif args.cmd == "prelabel":
        from .evaluate import prelabel
        prelabel()
    elif args.cmd == "review-sheet":
        from .review import write_sheet
        write_sheet(args.results, args.out)
    elif args.cmd == "apply-review":
        from .review import apply_review
        apply_review(args.sheet, dry_run=args.dry_run)
    elif args.cmd == "showcase":
        from .showcase import build
        build(args.results)
    elif args.cmd == "score":
        from .config import settings
        from .evaluate import score
        score(args.provider or settings.provider)


if __name__ == "__main__":
    main()
