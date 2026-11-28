"""Integration test — the full Mimir stack end-to-end.

Walks through:
    1. assess.py --from-xml FIXTURE --emit-json ENG.json
    2. autopilot.run(ENG, --fact-db FACTS) one pass dry-run
    3. reporting.write_report(ENG, --fact-db FACTS, --engagement-id)
    4. verify the generated markdown report contains the causal narrative

Caveats — this is deliberately a smoke test, not a correctness oracle:
  * Runs entirely offline (OLLAMA_HOST pinned to a dead port).
  * Uses the full_scan.xml fixture shipped with the repo.
  * Dry-run only; no real subprocess spawns except assess.py itself.
"""
import json
import os
import sys
import subprocess
import tempfile

os.environ["OLLAMA_HOST"] = "http://127.0.0.1:1"
os.environ["MIMIR_LLM_TIMEOUT"] = "0.5"

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, _REPO)

import autopilot                                  # noqa: E402
import autopilot_loop                             # noqa: E402
import fact_ledger                                # noqa: E402
import reporting                                  # noqa: E402


_FIXTURE = os.path.join(_REPO, "tests", "fixtures", "full_scan.xml")


def _tmp(suffix=""):
    fd, p = tempfile.mkstemp(suffix=suffix, prefix="mimir-integ-")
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


def test_full_stack_assess_then_autopilot_then_story_report():
    eng_path = _tmp(".json")
    fact_db = _tmp(".db")
    report_path = _tmp(".md")
    try:
        # 1. assess.py --from-xml fixture --emit-json ENG
        proc = subprocess.run(
            [sys.executable, os.path.join(_REPO, "assess.py"),
             "--from-xml", _FIXTURE, "--yes",
             "--emit-json", eng_path],
            cwd=_REPO, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=90, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        assert proc.returncode == 0, f"assess.py failed: {proc.stderr[-500:]}"
        assert os.path.exists(eng_path)
        with open(eng_path, encoding="utf-8") as fh:
            engagement = json.load(fh)
        # engagement must carry the staged basics.
        assert engagement.get("hosts")
        assert "findings" in engagement

        # 2. autopilot one pass, dry-run, with Fact ledger wired.
        out = autopilot.run(
            engagement, dry_run=True, noise_ceiling=10,
            accept_risk=["safe", "intrusive"],
            max_steps=20, timeout_s=10,
            fact_db=fact_db, engagement_id="integ-eng-1")
        # Facts landed in the ledger.
        facts = list(fact_ledger.replay(fact_db, "integ-eng-1"))
        assert facts, "autopilot did not write any Facts"
        # Each dry-run step should land a Fact with approved_by=system and
        # the io_nonce present.
        dry_facts = [f for f in facts if f["kind"] == "dry_run"]
        assert dry_facts
        for f in dry_facts[:3]:
            assert f["data"].get("approved_by") == "system"
            assert f["data"].get("io_nonce")

        # 3. story-mode renderer against the populated Fact ledger.
        story = reporting.build_fact_story_markdown(fact_db, "integ-eng-1")
        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write(story)
        assert os.path.exists(report_path)
        md = story
        assert "## Autopilot causal narrative" in md, \
            "story section missing from the narrative output"
        # The story should reference the Fact ledger's top-level counts
        # and at least one rendered step.
        assert f"**{len(facts)}** Facts" in md
    finally:
        _cleanup(eng_path, fact_db, report_path)


def test_autopilot_v2_loop_with_fact_db_links_source_fact_ids():
    """Loop variant: v2 run writes `parsed_result` Facts that cite the
    step Facts, and findings carry `source_fact_id`."""
    fact_db = _tmp(".db")
    try:
        engagement = {
            "hosts": [], "findings": [],
            "attack_paths": [{"id": "P-echo", "kind": "recon",
                              "steps": [{
                                  "order": 1, "technique_id": "T1046",
                                  "host": "10.0.0.5", "command":
                                  'echo "CVE-2024-99999 on probe.lab"',
                                  "risk": "safe"}]}],
            "modules": [],
        }
        summary = autopilot_loop.run_loop(
            engagement, max_iterations=1,
            autopilot_kwargs={"noise_ceiling": 10, "timeout_s": 10,
                              "fact_db": fact_db,
                              "engagement_id": "integ-loop"})
        # Loop ran at least one iteration and produced merged intel.
        assert summary["iterations"] >= 1
        # The ledger carries both the step Fact and a parsed_result Fact.
        step_facts = fact_ledger.list_facts(
            fact_db, "integ-loop", kind="executed_ok")
        parsed = fact_ledger.list_facts(
            fact_db, "integ-loop", kind="parsed_result")
        assert step_facts and parsed
        # parsed_result cites the step Fact.
        assert parsed[0]["from_fact_ids"] == [step_facts[0]["id"]]
        # Findings merged from the parse carry source_fact_id.
        findings = [f for f in (engagement.get("findings") or [])
                    if f.get("cve") == "CVE-2024-99999"]
        assert findings
        assert findings[0].get("source_fact_id") is not None
    finally:
        _cleanup(fact_db)
