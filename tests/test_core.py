import json

from triage import context, evaluate
from triage.verdict import VERDICT_SCHEMA, Verdict, fail_open, suppressed


def test_only_high_confidence_benign_is_suppressed():
    base = dict(reasoning="r", key_evidence=[], attack_technique="none", recommended_action="a")
    assert suppressed(Verdict(verdict="benign", confidence="high", **base))
    assert not suppressed(Verdict(verdict="benign", confidence="medium", **base))
    assert not suppressed(Verdict(verdict="true_positive", confidence="high", **base))
    assert not suppressed(fail_open("error"))


def test_schema_matches_model():
    assert set(VERDICT_SCHEMA["required"]) == set(Verdict.model_fields)


def test_trim_drops_noise_and_truncates():
    event = {"Message": "x", "@version": "1", "CommandLine": "a" * 5000, "User": "-", "Image": "c:\\x.exe"}
    out = context._trim(event)
    assert "Message" not in out and "User" not in out
    assert out["Image"] == "c:\\x.exe"
    assert len(out["CommandLine"]) < 1600


def test_score_counts_missed_attacks(tmp_path, monkeypatch):
    labels = tmp_path / "labels.csv"
    labels.write_text("alert_id,dataset,rule,label,notes,image,command_line,user,host\n"
                      "a1,d,r,malicious,,,,,\n"
                      "a2,d,r,benign,,,,,\n"
                      "a3,d,r,benign,,,,,\n")
    rows = [
        {"alert_id": "a1", "verdict": "benign", "confidence": "high"},     # missed attack
        {"alert_id": "a2", "verdict": "benign", "confidence": "high"},     # FP removed
        {"alert_id": "a3", "verdict": "needs_review", "confidence": "low"},
    ]
    vfile = tmp_path / "verdicts-fake.jsonl"
    vfile.write_text("\n".join(json.dumps({**r, "rule": "r", "dataset": "d", "reasoning": "x",
                                           "key_evidence": [], "attack_technique": "none",
                                           "recommended_action": "x", "seconds": 1.0,
                                           "meta": {}}) for r in rows))
    monkeypatch.setattr(evaluate, "LABELS", labels)
    monkeypatch.setattr(evaluate, "DATA_DIR", tmp_path)
    monkeypatch.setattr(evaluate, "verdicts_file", lambda p: vfile)
    report = evaluate.score("fake")
    assert "**50.0%**" in report          # 1 of 2 false positives removed
    assert "Missed attacks (suppressed malicious) | 0 | **1**" in report


def test_labelling_rule_matching():
    alert = {"dataset": "psexec_svcctl", "rule": {"title": "External Remote SMB Logon from Public IP"},
             "event": {"TargetUserName": "MORDORDC$", "IpAddress": "::1"}}
    machine = {"rule": "External Remote SMB Logon from Public IP", "where": {"TargetUserName": r".*\$$"}}
    user = {"rule": "External Remote SMB Logon from Public IP", "where": {"TargetUserName": "pgustavo"}}
    assert evaluate._matches(machine, alert)
    assert not evaluate._matches(user, alert)
    assert not evaluate._matches({"dataset": "other"}, alert)


def test_every_alert_in_rules_file_has_reason():
    import yaml
    rules = yaml.safe_load(evaluate.LABEL_RULES.read_text())["rules"]
    assert all(r["label"] in ("malicious", "benign") and r["reason"].strip() for r in rules)


def test_showcase_summary_and_escaping(tmp_path, monkeypatch):
    from triage import showcase
    run = tmp_path / "run"
    run.mkdir()
    base = {"reasoning": "</script><b>x</b>", "key_evidence": [], "attack_technique": "none",
            "recommended_action": "a", "dataset": "d", "rule": "r", "seconds": 1.0, "meta": {}}
    rows = [{"alert_id": "m1", "verdict": "true_positive", "confidence": "high", **base},
            {"alert_id": "b1", "verdict": "benign", "confidence": "high", **base},
            {"alert_id": "b2", "verdict": "benign", "confidence": "medium", **base}]
    (run / "verdicts-test.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    labels = {"m1": {"label": "malicious"}, "b1": {"label": "benign"}, "b2": {"label": "benign"}}
    monkeypatch.setattr(showcase, "read_labels", lambda: labels)
    monkeypatch.setattr(showcase, "SITE_DIR", tmp_path / "site")
    monkeypatch.setattr(showcase, "CHART", tmp_path / "chart.svg")
    monkeypatch.setattr(showcase, "ROOT", tmp_path)
    showcase.build(str(run))
    s = showcase.summarise(showcase.load_rows(run))
    assert (s["alerts"], s["fp_after"], s["tp_after"], s["missed"], s["queue_after"]) == (3, 1, 1, 0, 2)
    page = (tmp_path / "site" / "index.html").read_text()
    assert "</script><b>" not in page
    assert "<svg" in (tmp_path / "chart.svg").read_text()


def test_review_decisions_flip_and_override(tmp_path):
    from openpyxl import Workbook

    from triage import review

    wb = Workbook()
    ws = wb.active
    ws.title = "Review"
    ws.append(["Group", "Suggested label", "Decision", "Reason", "Status"])
    ws.append(["G01", "malicious", "Confirm", "", "Done"])
    ws.append(["G02", "benign", "Change", "Attacker's agent ran it", "Done"])
    ws.append(["G03", "benign", "Change", "", "Unsure"])
    alerts = wb.create_sheet("Alerts")
    alerts.append(["Group", "Alert ID"] + [""] * 9)
    alerts.append(["G01", "a1"] + [""] * 7 + ["benign", "Background noise"])
    alerts.append(["G01", "a2"] + [""] * 9)
    alerts.append(["G02", "a3"] + [""] * 9)
    alerts.append(["G03", "a4"] + [""] * 9)
    path = tmp_path / "review.xlsx"
    wb.save(path)

    decisions = review.read_decisions(str(path))
    assert decisions == {"a1": ("benign", "Background noise"), "a2": ("malicious", ""),
                         "a3": ("malicious", "Attacker's agent ran it")}
