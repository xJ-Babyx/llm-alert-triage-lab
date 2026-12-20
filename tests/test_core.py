import json

from triage import context, evaluate, run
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
