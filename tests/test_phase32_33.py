"""Unit tests for Phase 32 (report story) + Phase 33 (v3 LLM planner)."""
import json
import os
import sys
import tempfile

os.environ["OLLAMA_HOST"] = "http://127.0.0.1:1"
os.environ["MIMIR_LLM_TIMEOUT"] = "0.5"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fact_ledger                                # noqa: E402
import reporting                                  # noqa: E402
from slm import planner as slm_planner            # noqa: E402


def _tmp(suffix=""):
    fd, p = tempfile.mkstemp(suffix=suffix, prefix="p3233-")
    os.close(fd)
    return p


def _cleanup(*paths):
    for p in paths:
        for suffix in ("", "-wal", "-shm", "-journal"):
            x = p + suffix
            if os.path.exists(x):
                try:
                    os.unlink(x)
                except OSError:
                    pass


# --------------------------------------------------------------------------- #
# Phase 32 — build_fact_story
# --------------------------------------------------------------------------- #
def test_fact_story_is_empty_when_no_facts():
    assert reporting.build_fact_story_markdown(None, None) == ""
    assert reporting.build_fact_story_html(None, None) == ""


def test_fact_story_renders_steps_and_parsed_and_hints():
    db = _tmp(".db")
    try:
        step = fact_ledger.record(db_path=db, engagement_id="e1",
                                  kind="executed_ok", source="autopilot",
                                  data={"verdict": "executed_ok",
                                        "name": "nmap probe",
                                        "host": "10.0.0.5",
                                        "approved_by": "rule",
                                        "io_nonce": "abcd1234efgh5678",
                                        "command": "nmap -sV 10.0.0.5"})
        parsed = fact_ledger.record(db_path=db, engagement_id="e1",
                                    kind="parsed_result",
                                    source="autopilot-v2",
                                    from_fact_ids=[step],
                                    data={"source_tool": "nmap",
                                          "counts": {"hosts": 1,
                                                     "services": 2,
                                                     "findings": 0,
                                                     "urls": 0,
                                                     "hints": 1}})
        fact_ledger.record(db_path=db, engagement_id="e1", kind="hint",
                           source="autopilot-v2", from_fact_ids=[parsed],
                           data={"hint": "SMB null-session worth a try"})
        md = reporting.build_fact_story_markdown(db, "e1")
        assert "## Autopilot causal narrative" in md
        assert f"#{step}" in md
        assert f"#{parsed}" in md
        assert "null-session" in md
    finally:
        _cleanup(db)


def test_fact_story_renders_sidequestions_and_reopens():
    db = _tmp(".db")
    try:
        root = fact_ledger.record(db_path=db, engagement_id="e2",
                                  kind="executed_ok", source="autopilot",
                                  data={"verdict": "executed_ok",
                                        "name": "x", "host": "h1",
                                        "approved_by": "rule",
                                        "io_nonce": "n"})
        fact_ledger.reopen(db_path=db, fact_id=root,
                           reason="false positive on re-check")
        asked = fact_ledger.record(db_path=db, engagement_id="e2",
                                   kind="sidequestion:pending",
                                   source="operator",
                                   data={"question": "which cred set?"})
        fact_ledger.record(db_path=db, engagement_id="e2",
                           kind="sidequestion:answered",
                           source="operator", from_fact_ids=[asked],
                           data={"answer": "set-A"})
        md = reporting.build_fact_story_markdown(db, "e2")
        assert "Corrective facts (reopen)" in md
        assert "false positive" in md
        assert "Operator sidequestions" in md
        assert "which cred set?" in md
        assert "set-A" in md
    finally:
        _cleanup(db)


def test_fact_story_html_wraps_markdown():
    db = _tmp(".db")
    try:
        fact_ledger.record(db_path=db, engagement_id="eh",
                           kind="executed_ok", source="autopilot",
                           data={"verdict": "executed_ok", "name": "x",
                                 "host": "h", "approved_by": "rule",
                                 "io_nonce": "n", "command": "echo hi"})
        html = reporting.build_fact_story_html(db, "eh")
        assert "<section" in html
        assert "autopilot-fact-story" in html
        assert "Autopilot causal narrative" in html
    finally:
        _cleanup(db)


# --------------------------------------------------------------------------- #
# Phase 33 — slm.planner
# --------------------------------------------------------------------------- #
def _force_llm_offline():
    """Monkey-patch llm.available -> False so qualia.decide takes the
    deterministic fallback path regardless of what Ollama is doing on
    the host. Module-load ordering in run_tests.py caches DEFAULT_HOST
    before env-var changes land, so overriding `available` is the
    reliable way."""
    import llm
    original = llm.available
    llm.available = lambda: False
    return lambda: setattr(llm, "available", original)


def test_planner_deterministic_fallback_emits_hint_commands():
    undo = _force_llm_offline()
    try:
        eng = {"hosts": [], "findings": [],
               "hints": ["SMB on 10.0.0.5:445 — try null-session enum"]}
        proposals = slm_planner.propose_next_steps(eng, max_proposals=4)
        assert proposals
        assert any("enum4linux" in p.get("command", "") for p in proposals)
    finally:
        undo()


def test_planner_fallback_from_unverified_findings():
    undo = _force_llm_offline()
    try:
        eng = {"hosts": [], "hints": [],
               "findings": [{"host": "web.lab", "verified": False,
                             "title": "missing HSTS"}]}
        proposals = slm_planner.propose_next_steps(eng, max_proposals=2)
        assert any("curl" in p.get("command", "") for p in proposals)
    finally:
        undo()


def test_planner_validate_proposal_rejects_junk():
    assert slm_planner._validate_proposal({}) is False
    assert slm_planner._validate_proposal(
        {"command": "x", "risk": "safe", "noise": 3}) is True
    assert slm_planner._validate_proposal(
        {"command": "x", "risk": "evil", "noise": 3}) is False
    assert slm_planner._validate_proposal(
        {"command": "x", "risk": "safe", "noise": 99}) is False
    assert slm_planner._validate_proposal(
        {"command": "x\nx", "risk": "safe", "noise": 3}) is False


def test_planner_proposals_to_steps_shape():
    props = [{"technique_id": "T1046", "name": "probe",
              "host": "10.0.0.5", "command": "nmap -sV 10.0.0.5",
              "risk": "safe", "noise": 3, "rationale": "r"}]
    steps = slm_planner.proposals_to_steps(props, start_order=5)
    assert steps[0]["order"] == 5
    assert steps[0]["technique_id"] == "T1046"
    assert steps[0]["command"] == "nmap -sV 10.0.0.5"
    assert steps[0]["source"] == "slm.planner"
    assert steps[0]["tactic"] == "Discovery"


def test_planner_restage_appends_to_v3_synth_path():
    undo = _force_llm_offline()
    try:
        eng = {"hosts": [], "findings": [],
               "hints": ["SMB on 10.0.0.5:445 — null-session enum"],
               "attack_paths": []}
        added, proposals = slm_planner.restage(
            eng, max_proposals=2, noise_ceiling=10,
            accept_risk=("safe", "intrusive"))
        assert added >= 1
        synth = [p for p in eng["attack_paths"]
                 if p["id"] == "AUTOPILOT-V3-SYNTH"]
        assert synth
        assert synth[0]["steps"]
    finally:
        undo()


def test_planner_restage_respects_noise_and_risk_filters():
    undo = _force_llm_offline()
    try:
        eng = {"hosts": [], "findings": [],
               "hints": ["SMB on 10.0.0.5:445 — null-session enum"]}
        # safe-only + noise ceiling 2 — enum4linux is noise=3.
        added, _ = slm_planner.restage(
            eng, max_proposals=4, noise_ceiling=2, accept_risk=("safe",))
        assert added == 0
    finally:
        undo()


def test_planner_restage_dedups_identical_commands():
    undo = _force_llm_offline()
    try:
        eng = {"hosts": [], "findings": [],
               "hints": ["SMB on 10.0.0.5:445 — null-session enum"]}
        autopilot_kwargs = {"max_proposals": 2, "noise_ceiling": 10,
                            "accept_risk": ("safe", "intrusive")}
        slm_planner.restage(eng, **autopilot_kwargs)
        first_count = len(eng["attack_paths"][0]["steps"])
        slm_planner.restage(eng, **autopilot_kwargs)
        second_count = len(eng["attack_paths"][0]["steps"])
        assert first_count == second_count
    finally:
        undo()


def test_planner_records_fact_per_proposal_when_fact_db_set():
    undo = _force_llm_offline()
    db = _tmp(".db")
    try:
        eng = {"hosts": [], "findings": [],
               "hints": ["SMB on 10.0.0.5:445 — try null-session"],
               "attack_paths": []}
        added, _ = slm_planner.restage(
            eng, max_proposals=1, noise_ceiling=10,
            accept_risk=("safe", "intrusive"),
            fact_db=db, engagement_id="eng-plan")
        assert added >= 1
        rows = fact_ledger.list_facts(db, "eng-plan",
                                      kind="planner_proposal")
        assert rows
        assert rows[0]["source"] == "slm.planner"
    finally:
        undo(); _cleanup(db)
