"""Phase 34 — tamper-evident autonomous runs.

Covers all four new patterns:

  * SAFETY_CRITICAL_SLOTS gate chain contract (Decepticon):
      - module-load check: every contract name resolves to a callable gate
      - run()-level check: the gates tuple can't drop an entry undetected
      - MIMIR_ALLOW_UNSAFE_GATES=1 is the only override
      - GateChainIncompleteError names what's missing

  * Digest-bound approval (Strix):
      - compute_plan_hash stable for same input, changes with mutation
      - emit_plan writes {plan_hash, steps} JSON
      - approve_plan_hash match -> run proceeds, plan_hash_approved stamped
      - approve_plan_hash mismatch -> aborted_plan_hash_mismatch, exit 2
      - every executed/dry-run record carries plan_hash

  * Pin history + rollback-last (ARTEX RSI):
      - every promote snapshots prior pins into history
      - rollback-last restores the previous current + pops history
      - no history -> rollback-last is a no-op returning None
      - MAX_HISTORY cap holds
      - flat (Phase 27) schema is transparently migrated on load
      - CLI --show-history and --rollback-last

  * Negative-results section (Decepticon):
      - groups skipped Facts by gate kind
      - shows executed/total fraction
      - cites approved plan hash
      - falls through gracefully with no skips
"""
import json
import os
import sys
import tempfile

# Pin OLLAMA_HOST at a dead port so nothing we exercise accidentally hits a
# real local daemon during the test run.
os.environ["OLLAMA_HOST"] = "http://127.0.0.1:1"
os.environ["MIMIR_LLM_TIMEOUT"] = "0.5"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import autopilot                                 # noqa: E402
import fact_ledger                                # noqa: E402
import reporting                                  # noqa: E402
from slm import promote as slm_promote            # noqa: E402
import mimir_slm                                   # noqa: E402


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _tmp(suffix=""):
    fd, p = tempfile.mkstemp(suffix=suffix, prefix="p34-")
    os.close(fd)
    return p


def _cleanup(*paths):
    for p in paths:
        for suffix in ("", "-wal", "-shm", "-journal", ".tmp"):
            x = (p or "") + suffix
            if x and os.path.exists(x):
                try:
                    os.unlink(x)
                except OSError:
                    pass


def _mkeng(steps):
    return {"attack_paths": [{"id": "P", "kind": "recon", "steps": steps}],
            "modules": []}


def _mkstep(**over):
    base = {"technique_id": "T1046", "host": "10.0.0.5",
            "command": "echo probe", "risk": "safe",
            "order": 1, "noise": 0}
    base.update(over)
    return base


# --------------------------------------------------------------------------- #
# #1 SAFETY_CRITICAL_SLOTS — gate chain contract
# --------------------------------------------------------------------------- #
def test_gate_chain_contract_lists_all_nine_gates():
    assert len(autopilot._GATE_CHAIN_CONTRACT) == 9
    expected = {
        "_gate_institutional", "_gate_scope", "_gate_window",
        "_gate_forbidden_tech", "_gate_noise", "_gate_risk",
        "_gate_command_safety", "_gate_argv_allowlist",
        "_gate_dial_time_scope",
    }
    assert set(autopilot._GATE_CHAIN_CONTRACT) == expected


def test_gate_chain_contract_every_name_is_callable():
    for name in autopilot._GATE_CHAIN_CONTRACT:
        gate = getattr(autopilot, name, None)
        assert gate is not None and callable(gate), \
            f"gate {name!r} missing or not callable"


def test_assert_gate_chain_passes_on_intact_module():
    # Default call with no gate_names arg validates the module-level check.
    autopilot._assert_gate_chain_intact()


def test_assert_gate_chain_raises_when_tuple_drops_entry():
    # Simulate a hand-edited run()-local gates tuple that dropped a gate.
    partial = [n for n in autopilot._GATE_CHAIN_CONTRACT
               if n != "_gate_argv_allowlist"]
    try:
        autopilot._assert_gate_chain_intact(gate_names=partial)
        raise AssertionError("expected GateChainIncompleteError")
    except autopilot.GateChainIncompleteError as exc:
        assert "_gate_argv_allowlist" in str(exc)


def test_assert_gate_chain_raises_when_gate_function_missing():
    # Point to a contract entry that doesn't exist in the module.
    original = autopilot._GATE_CHAIN_CONTRACT
    try:
        autopilot._GATE_CHAIN_CONTRACT = original + ("_gate_does_not_exist",)
        try:
            autopilot._assert_gate_chain_intact()
            raise AssertionError("expected GateChainIncompleteError")
        except autopilot.GateChainIncompleteError as exc:
            assert "_gate_does_not_exist" in str(exc)
    finally:
        autopilot._GATE_CHAIN_CONTRACT = original


def test_mimir_allow_unsafe_gates_env_silences_contract_violation():
    original = autopilot._GATE_CHAIN_CONTRACT
    prev = os.environ.pop("MIMIR_ALLOW_UNSAFE_GATES", None)
    try:
        os.environ["MIMIR_ALLOW_UNSAFE_GATES"] = "1"
        autopilot._GATE_CHAIN_CONTRACT = original + ("_gate_does_not_exist",)
        # Should NOT raise — explicit opt-out.
        autopilot._assert_gate_chain_intact()
    finally:
        autopilot._GATE_CHAIN_CONTRACT = original
        if prev is None:
            os.environ.pop("MIMIR_ALLOW_UNSAFE_GATES", None)
        else:
            os.environ["MIMIR_ALLOW_UNSAFE_GATES"] = prev


# --------------------------------------------------------------------------- #
# #2 Digest-bound approval — compute_plan_hash
# --------------------------------------------------------------------------- #
def test_compute_plan_hash_is_stable_for_same_steps():
    steps = [_mkstep(command="nmap -sV 10.0.0.1"),
             _mkstep(command="httpx -u http://10.0.0.1/")]
    h1 = autopilot.compute_plan_hash(steps)
    h2 = autopilot.compute_plan_hash(steps)
    assert h1 == h2
    assert len(h1) == 64            # SHA256 hex
    assert all(c in "0123456789abcdef" for c in h1)


def test_compute_plan_hash_changes_when_command_mutates():
    base = [_mkstep(command="nmap -sV 10.0.0.1")]
    tampered = [_mkstep(command="nmap -sV 10.0.0.1; rm -rf /")]
    assert autopilot.compute_plan_hash(base) != \
        autopilot.compute_plan_hash(tampered)


def test_compute_plan_hash_changes_when_order_differs():
    a = [_mkstep(command="A"), _mkstep(command="B")]
    b = [_mkstep(command="B"), _mkstep(command="A")]
    assert autopilot.compute_plan_hash(a) != autopilot.compute_plan_hash(b)


def test_compute_plan_hash_empty_steps_is_stable():
    h = autopilot.compute_plan_hash([])
    assert isinstance(h, str) and len(h) == 64


def test_emit_plan_writes_hash_and_steps_json():
    eng = _mkeng([_mkstep(command="nmap 10.0.0.1",
                          host="10.0.0.1", technique_id="T1046")])
    p = _tmp(".json")
    try:
        plan_hash = autopilot.emit_plan(eng, p)
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        assert data["plan_hash"] == plan_hash
        assert data["step_count"] == 1
        assert data["steps"][0]["command"] == "nmap 10.0.0.1"
        assert data["steps"][0]["host"] == "10.0.0.1"
        assert data["steps"][0]["technique_id"] == "T1046"
    finally:
        _cleanup(p)


# --------------------------------------------------------------------------- #
# #2 Digest-bound approval — run() integration
# --------------------------------------------------------------------------- #
def test_run_with_matching_approve_plan_hash_executes():
    eng = _mkeng([_mkstep(command="echo probe", host="10.0.0.5",
                          risk="safe", noise=0)])
    h = autopilot.compute_plan_hash(autopilot._walk_step_commands(eng))
    out = autopilot.run(eng, dry_run=True, approve_plan_hash=h)
    assert out["summary"]["aborted"] is False
    assert out["summary"]["plan_hash"] == h
    assert out["summary"]["plan_hash_approved"] == h
    assert len(out["results"]) == 1
    assert out["results"][0]["verdict"] == "dry_run"
    assert out["results"][0]["plan_hash_approved"] == h


def test_run_with_wrong_approve_plan_hash_aborts_with_mismatch():
    eng = _mkeng([_mkstep(command="echo probe", host="10.0.0.5",
                          risk="safe", noise=0)])
    out = autopilot.run(eng, dry_run=True,
                        approve_plan_hash="0" * 64)
    assert out["summary"]["aborted"] is True
    assert out["summary"]["aborted_by"] == "plan_hash_mismatch"
    assert out["summary"]["verdicts"].get("aborted_plan_hash_mismatch") == 1
    # No steps ran — the single result is the abort record.
    assert out["results"][0]["verdict"] == "aborted_plan_hash_mismatch"
    assert out["results"][0]["expected_plan_hash"] == "0" * 64
    assert out["results"][0]["computed_plan_hash"] != "0" * 64


def test_run_without_approve_plan_hash_still_stamps_plan_hash():
    eng = _mkeng([_mkstep(command="echo a", host="10.0.0.5")])
    out = autopilot.run(eng, dry_run=True)
    assert out["summary"]["aborted"] is False
    assert "plan_hash" in out["summary"]
    # plan_hash_approved not present when operator didn't require approval.
    assert "plan_hash_approved" not in out["summary"]
    assert "plan_hash_approved" not in out["results"][0]
    # But plan_hash (observability-only) IS present on the record.
    assert out["results"][0]["plan_hash"] == out["summary"]["plan_hash"]


def test_cli_approve_plan_hash_mismatch_returns_exit_2():
    eng = _mkeng([_mkstep(command="echo probe")])
    eng_path = _tmp(".json")
    try:
        with open(eng_path, "w", encoding="utf-8") as fh:
            json.dump(eng, fh)
        rc = autopilot.main([eng_path, "--yes-i-am-authorized",
                             "--dry-run",
                             "--approve-plan-hash", "f" * 64])
        assert rc == 2, f"expected exit 2, got {rc}"
    finally:
        _cleanup(eng_path)


def test_cli_emit_plan_writes_file_and_skips_authorization():
    eng = _mkeng([_mkstep(command="echo probe")])
    eng_path = _tmp(".json")
    plan_path = _tmp("-plan.json")
    try:
        with open(eng_path, "w", encoding="utf-8") as fh:
            json.dump(eng, fh)
        # Explicitly NOT passing --yes-i-am-authorized — plan emission
        # is operator-review and doesn't execute, so it's authorised-free.
        rc = autopilot.main([eng_path, "--emit-plan", plan_path])
        assert rc == 0
        assert os.path.exists(plan_path)
        with open(plan_path, encoding="utf-8") as fh:
            data = json.load(fh)
        assert "plan_hash" in data and len(data["plan_hash"]) == 64
        assert data["step_count"] == 1
    finally:
        _cleanup(eng_path, plan_path)


def test_plan_hash_mismatch_writes_fact_when_fact_db_set():
    eng = _mkeng([_mkstep(command="echo probe")])
    fdb = _tmp(".sqlite")
    try:
        out = autopilot.run(eng, dry_run=True,
                            approve_plan_hash="0" * 64,
                            fact_db=fdb, engagement_id="p34")
        assert out["summary"]["aborted_by"] == "plan_hash_mismatch"
        facts = list(fact_ledger.replay(fdb, "p34"))
        kinds = [f["kind"] for f in facts]
        assert "aborted_plan_hash_mismatch" in kinds
    finally:
        _cleanup(fdb)


# --------------------------------------------------------------------------- #
# #3 Pin history — slm.promote
# --------------------------------------------------------------------------- #
def test_promote_first_call_leaves_history_empty():
    p = _tmp(".json")
    try:
        slm_promote.promote("mimir-slm:1", path=p)
        full = slm_promote.load_full(path=p)
        assert full["current"] == {"planner": "mimir-slm:1",
                                   "adviser": "mimir-slm:1"}
        assert full["history"] == []
    finally:
        _cleanup(p)


def test_promote_second_call_snapshots_prior_into_history():
    p = _tmp(".json")
    try:
        slm_promote.promote("mimir-slm:1", path=p)
        slm_promote.promote("mimir-slm:2", path=p)
        full = slm_promote.load_full(path=p)
        assert full["current"] == {"planner": "mimir-slm:2",
                                   "adviser": "mimir-slm:2"}
        assert len(full["history"]) == 1
        assert full["history"][0]["pins"] == {"planner": "mimir-slm:1",
                                              "adviser": "mimir-slm:1"}
        assert isinstance(full["history"][0]["ts"], str) \
            and full["history"][0]["ts"]
    finally:
        _cleanup(p)


def test_promote_identical_state_does_not_grow_history():
    p = _tmp(".json")
    try:
        slm_promote.promote("mimir-slm:1", path=p)
        slm_promote.promote("mimir-slm:1", path=p)   # same tag + roles
        full = slm_promote.load_full(path=p)
        assert full["history"] == []
    finally:
        _cleanup(p)


def test_rollback_last_restores_previous_pins():
    p = _tmp(".json")
    try:
        slm_promote.promote("mimir-slm:1", path=p)
        slm_promote.promote("mimir-slm:2", path=p)
        restored = slm_promote.rollback_last(path=p)
        assert restored == {"planner": "mimir-slm:1",
                            "adviser": "mimir-slm:1"}
        full = slm_promote.load_full(path=p)
        assert full["current"] == {"planner": "mimir-slm:1",
                                   "adviser": "mimir-slm:1"}
        # The restored snapshot is popped from history.
        assert full["history"] == []
    finally:
        _cleanup(p)


def test_rollback_last_returns_none_when_no_history():
    p = _tmp(".json")
    try:
        slm_promote.promote("mimir-slm:1", path=p)
        # No second promote → no history → nothing to restore.
        restored = slm_promote.rollback_last(path=p)
        assert restored is None
        # And the current state is unchanged.
        full = slm_promote.load_full(path=p)
        assert full["current"] == {"planner": "mimir-slm:1",
                                   "adviser": "mimir-slm:1"}
    finally:
        _cleanup(p)


def test_rollback_last_on_empty_file_returns_none():
    p = _tmp(".json")
    try:
        # File doesn't exist at all.
        assert slm_promote.rollback_last(path=p) is None
    finally:
        _cleanup(p)


def test_promote_history_cap_is_MAX_HISTORY():
    p = _tmp(".json")
    try:
        # MAX_HISTORY + a few: the oldest entries should drop out.
        for i in range(slm_promote.MAX_HISTORY + 3):
            slm_promote.promote(f"mimir-slm:{i}", path=p)
        full = slm_promote.load_full(path=p)
        assert len(full["history"]) == slm_promote.MAX_HISTORY
        # Most recent history entry is the state BEFORE the latest promote.
        assert full["history"][-1]["pins"] == {
            "planner": f"mimir-slm:{slm_promote.MAX_HISTORY + 1}",
            "adviser": f"mimir-slm:{slm_promote.MAX_HISTORY + 1}",
        }
    finally:
        _cleanup(p)


def test_legacy_flat_schema_still_loads_as_current():
    p = _tmp(".json")
    try:
        # Simulate a Phase-27 file with the old flat shape on disk.
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"planner": "legacy-tag",
                       "adviser": "legacy-tag"}, fh)
        current = slm_promote.load_pins(path=p)
        assert current == {"planner": "legacy-tag",
                           "adviser": "legacy-tag"}
        full = slm_promote.load_full(path=p)
        assert full["current"] == current
        assert full["history"] == []
        # And a promote migrates it to the new shape on disk.
        slm_promote.promote("new-tag", path=p)
        with open(p, encoding="utf-8") as fh:
            raw = json.load(fh)
        assert "current" in raw and "history" in raw
        assert raw["current"] == {"planner": "new-tag", "adviser": "new-tag"}
        # The legacy state is snapshotted into history.
        assert len(raw["history"]) == 1
        assert raw["history"][0]["pins"] == {"planner": "legacy-tag",
                                             "adviser": "legacy-tag"}
    finally:
        _cleanup(p)


def test_pin_for_still_works_with_history_schema():
    # Phase 27 test guarantees pin_for works with flat schema; this
    # confirms it still works with the nested Phase-34 schema.
    p = _tmp(".json")
    try:
        slm_promote.promote("mimir-slm:1", path=p)
        slm_promote.promote("mimir-slm:2", path=p)
        assert slm_promote.pin_for("planner", path=p) == "mimir-slm:2"
        assert slm_promote.pin_for("narrator", path=p) is None
    finally:
        _cleanup(p)


def test_show_reports_history_count():
    p = _tmp(".json")
    try:
        slm_promote.promote("a", path=p)
        slm_promote.promote("b", path=p)
        slm_promote.promote("c", path=p)
        s = slm_promote.show(path=p)
        assert s["history_count"] == 2   # snapshots of state before c, before b
        assert s["pins"] == {"planner": "c", "adviser": "c"}
    finally:
        _cleanup(p)


# --------------------------------------------------------------------------- #
# CLI — mimir-slm promote --show-history / --rollback-last
# --------------------------------------------------------------------------- #
def test_cli_show_history_prints_entries():
    p = _tmp(".json")
    prev = os.environ.pop("MIMIR_LLM_PINS", None)
    try:
        os.environ["MIMIR_LLM_PINS"] = p
        mimir_slm.main(["promote", "a"])
        mimir_slm.main(["promote", "b"])
        rc = mimir_slm.main(["promote", "--show-history"])
        assert rc == 0
    finally:
        if prev is None:
            os.environ.pop("MIMIR_LLM_PINS", None)
        else:
            os.environ["MIMIR_LLM_PINS"] = prev
        _cleanup(p)


def test_cli_rollback_last_restores_previous():
    p = _tmp(".json")
    prev = os.environ.pop("MIMIR_LLM_PINS", None)
    try:
        os.environ["MIMIR_LLM_PINS"] = p
        mimir_slm.main(["promote", "tag-a"])
        mimir_slm.main(["promote", "tag-b"])
        rc = mimir_slm.main(["promote", "--rollback-last"])
        assert rc == 0
        full = slm_promote.load_full(path=p)
        assert full["current"] == {"planner": "tag-a", "adviser": "tag-a"}
    finally:
        if prev is None:
            os.environ.pop("MIMIR_LLM_PINS", None)
        else:
            os.environ["MIMIR_LLM_PINS"] = prev
        _cleanup(p)


def test_cli_rollback_last_with_no_history_returns_exit_2():
    p = _tmp(".json")
    prev = os.environ.pop("MIMIR_LLM_PINS", None)
    try:
        os.environ["MIMIR_LLM_PINS"] = p
        mimir_slm.main(["promote", "only-one"])
        rc = mimir_slm.main(["promote", "--rollback-last"])
        assert rc == 2
    finally:
        if prev is None:
            os.environ.pop("MIMIR_LLM_PINS", None)
        else:
            os.environ["MIMIR_LLM_PINS"] = prev
        _cleanup(p)


# --------------------------------------------------------------------------- #
# #4 Negative-results section
# --------------------------------------------------------------------------- #
def test_negative_results_shows_executed_fraction_and_plan_hash():
    fdb = _tmp(".sqlite")
    try:
        # Seed one executed (with approved plan_hash) + two skipped Facts.
        fact_ledger.record(db_path=fdb, engagement_id="p34",
                           kind="executed_ok", source="autopilot",
                           data={"name": "s1", "host": "10.0.0.5",
                                 "command": "echo ok",
                                 "verdict": "executed_ok",
                                 "plan_hash": "deadbeef" * 8,
                                 "plan_hash_approved": "deadbeef" * 8})
        fact_ledger.record(db_path=fdb, engagement_id="p34",
                           kind="skipped_noise", source="autopilot",
                           data={"name": "s2", "host": "10.0.0.5",
                                 "command": "nmap -A loud",
                                 "reason": "noise 9>5"})
        fact_ledger.record(db_path=fdb, engagement_id="p34",
                           kind="skipped_institutional", source="autopilot",
                           data={"name": "s3", "host": "target.gov",
                                 "command": "nmap target.gov",
                                 "reason": "tld_block:.gov"})
        md = reporting.build_fact_story_markdown(fdb, "p34")
        assert "Tested surface vs deferred coverage" in md
        # 1 of 3 executed = 33.3%
        assert "**1**" in md and "**3**" in md and "33.3%" in md
        # Group headers by gate label.
        assert "Noise ceiling" in md
        assert "Institutional-TLD block" in md
        # Approved plan hash is cited (truncated).
        assert "Approved plan hash" in md
        assert "deadbeefdeadbeef" in md
    finally:
        _cleanup(fdb)


def test_negative_results_with_no_skips_shows_everything_ran():
    fdb = _tmp(".sqlite")
    try:
        fact_ledger.record(db_path=fdb, engagement_id="p34",
                           kind="executed_ok", source="autopilot",
                           data={"name": "s1", "host": "h",
                                 "command": "echo ok",
                                 "verdict": "executed_ok",
                                 "plan_hash": "aa" * 32})
        md = reporting.build_fact_story_markdown(fdb, "p34")
        assert "Tested surface vs deferred coverage" in md
        assert "every staged step ran" in md
    finally:
        _cleanup(fdb)


def test_negative_results_no_facts_returns_empty_string():
    # When there's no fact DB / no facts, the whole story is empty.
    md = reporting.build_fact_story_markdown(None, None)
    assert md == ""


def test_gate_label_fallback_for_unknown_kind():
    assert reporting._gate_label("skipped_noise") == "Noise ceiling"
    # Unknown-but-well-formed kind degrades gracefully.
    assert reporting._gate_label("skipped_quantum_entanglement") \
        == "Quantum entanglement"
