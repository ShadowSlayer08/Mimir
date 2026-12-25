#!/usr/bin/env python3
"""
autopilot.py — Mimir Autopilot v1: run the staged plan automatically.

Authorized / lab / CTF / VAPT / red-team use only.

The default Mimir flow STAGES a plan and hands it to a human operator to run.
Autopilot v1 is the explicit opt-in that lets the engine RUN the staged
commands itself, ONE PASS, with the same safety layers already in front of
every subprocess spawn:

  1. Institutional TLD hard-block (.gov / .mil / .edu / .int + country variants)
     — never bypassable without MIMIR_ALLOW_INSTITUTIONAL=1.
  2. ROE scope — the host must be in_scope and must NOT be out_of_scope.
  3. ROE allowed-window — the current time must fall inside the window, if set.
  4. Forbidden-technique list — per-ROE ATT&CK id block.
  5. Noise ceiling — the step's noise score (from opsec.py) must be <= ceiling
     (default 5 = safe recon only; raise with --noise-ceiling).
  6. Risk-tag filter — the step's risk (safe|intrusive) must be in --accept-risk
     (default: safe only; operator opts into intrusive explicitly).
  7. Interactive confirmation — --confirm prompts per step before fire.
  8. Dry-run — --dry-run prints what WOULD run, fires nothing.
  9. Max-steps cap — hard ceiling on steps considered (default 50).
 10. Per-step timeout — subprocess hard-killed after this many seconds (default 60).

Every step produces a structured verdict, written to:
  * stdout (one line per step)
  * --log <FILE> (JSONL — one JSON object per step)
  * --ledger <DB> (ledger.autopilot_log + ledger.autopilot_runs tables)

Verdicts: executed_ok | executed_nonzero | skipped_scope | skipped_window |
          skipped_noise | skipped_risk | skipped_institutional |
          skipped_forbidden_technique | skipped_user_declined |
          dry_run | timeout | aborted

AUTOPILOT V1 DOES NOT:
  * Re-plan based on observed results (that's v2 — iterative agent loop).
  * Install tools. If `nmap` is not on PATH, the step fails with exit-code 127.
  * Ship exploit code. Autopilot runs the tools the OPERATOR installed.

Resumability: each run writes a `.autopilot-run.json` file; passing --resume
<FILE> skips every step whose verdict was executed_ok / dry_run on the prior run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone


def _force_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:                                          # pragma: no cover
            pass


_force_utf8_stdio()

# Default knob values — the operator opts up to intrusive explicitly.
DEFAULT_NOISE_CEILING = 5
DEFAULT_RISK_ACCEPT = frozenset(["safe"])
DEFAULT_MAX_STEPS = 50
DEFAULT_TIMEOUT_S = 60
# Phase 28 — autonomous-mode hardening knobs.
DEFAULT_BUDGET_TOKENS = 0        # 0 = unbounded
DEFAULT_BUDGET_TURNS  = 0        # 0 = unbounded

# Commands we refuse to pass to a shell even if the operator opts up to intrusive —
# these are the "really don't execute this" patterns no sane autopilot run should
# hit. Belt-and-braces: the staged engine SHOULDN'T emit these, but paranoid parsing.
_FORBIDDEN_CMD_PATTERNS = (
    re.compile(r"\brm\s+-rf?\s+/\s*$", re.I),           # rm -rf /
    re.compile(r"\bmkfs\.|dd\s+if=.*of=/dev/", re.I),    # filesystem/disk writes
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:", re.I),      # fork bomb
    re.compile(r"\binsmod\b|\brmmod\b|\bmodprobe\b", re.I),  # kernel module ops
    re.compile(r"\biptables\s+-F\b|\bufw\s+disable\b", re.I),# firewall reset
    re.compile(r"\bshutdown\b|\bhalt\b|\breboot\b|\bpoweroff\b", re.I),
    # Anti-forensics / log clearing:
    re.compile(r"\bwevtutil\s+cl\b|\bClear-EventLog\b|>\s*/var/log/.*", re.I),
)


# --------------------------------------------------------------------------- #
# Step extraction
# --------------------------------------------------------------------------- #
def _walk_step_commands(eng):
    """Flatten the engagement into a list of {path_id, order, host, command,
    risk, noise, attack, tactic, phase} executable step dicts.

    Order of emission: attack-path steps first (ordered by rank), then module
    checks (ordered by module). Each step carries enough context for every gate.
    """
    steps = []

    # Ensure opsec annotations are present (idempotent).
    try:
        import opsec
        opsec.annotate_paths(eng.get("attack_paths") or [])
        opsec.annotate_modules(eng.get("modules") or [])
    except Exception:                                              # pragma: no cover
        pass

    for p in (eng.get("attack_paths") or []):
        pid = p.get("id", "")
        kind = p.get("kind", "")
        for s in (p.get("steps") or []):
            cmd = (s.get("command") or s.get("guidance") or "").strip()
            if not cmd or cmd.startswith("#"):
                continue
            steps.append({
                "source": "path",
                "path_id": pid,
                "path_kind": kind,
                "order": s.get("order", 0),
                "host": s.get("host", ""),
                "command": cmd,
                "risk": (s.get("risk") or "safe").lower(),
                "noise": int(s.get("noise", 0) or 0),
                "attack": s.get("technique_id", ""),
                "tactic": s.get("tactic", ""),
                "phase": kind or "attack-path",
                "name": f"{pid}#{s.get('order', 0)} {s.get('technique', '')}",
            })

    for m in (eng.get("modules") or []):
        module_name = m.get("module", "")
        target = m.get("target", "") or m.get("host", "")
        host = target
        if host.startswith(("http://", "https://")):
            host = host.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        for c in (m.get("checks") or []):
            cmd = (c.get("command") or "").strip()
            if not cmd or cmd.startswith("#"):
                continue
            steps.append({
                "source": "module",
                "path_id": module_name,
                "path_kind": "module",
                "order": 0,
                "host": host,
                "command": cmd,
                "risk": (c.get("risk") or "safe").lower(),
                "noise": int(c.get("noise", 0) or 0),
                "attack": c.get("attack", ""),
                "tactic": "Recon" if (c.get("risk") or "safe") == "safe" else "Active",
                "phase": module_name,
                "name": f"{module_name}:{c.get('name', '')}",
            })

    return steps


# --------------------------------------------------------------------------- #
# Gates — each returns (ok, reason). All gates run before every execution.
# --------------------------------------------------------------------------- #
def _gate_institutional(step):
    try:
        import roe
        reason = roe.institutional_block_reason(step["host"])
        if reason:
            return False, reason
    except Exception:                                              # pragma: no cover
        pass
    return True, ""


def _gate_scope(step, rules):
    if not rules:
        return True, ""
    try:
        from roe import _in_scope
        ok, reason = _in_scope(step["host"], rules)
        if not ok:
            return False, reason
    except Exception:                                              # pragma: no cover
        pass
    return True, ""


def _gate_window(rules, at_ts=None):
    if not rules:
        return True, ""
    try:
        from roe import _in_window
        ok, reason = _in_window(rules, at_ts)
        if not ok:
            return False, reason
    except Exception:                                              # pragma: no cover
        pass
    return True, ""


def _gate_forbidden_tech(step, rules):
    if not rules:
        return True, ""
    tech = step.get("attack") or ""
    forbidden = set(rules.get("forbidden_techniques") or [])
    if tech and tech in forbidden:
        return False, f"forbidden_technique:{tech}"
    return True, ""


def _gate_noise(step, ceiling):
    if step.get("noise", 0) > ceiling:
        return False, f"noise_above_ceiling:{step['noise']}>{ceiling}"
    return True, ""


def _gate_risk(step, accept):
    risk = step.get("risk") or "safe"
    if risk not in accept:
        return False, f"risk_not_accepted:{risk}"
    return True, ""


def _gate_command_safety(step):
    """Last-resort command content gate — belt-and-braces against anything the
    staging engine shouldn't have emitted (no rm -rf, fork bombs, firewall
    resets, anti-forensics)."""
    cmd = step.get("command", "")
    for pat in _FORBIDDEN_CMD_PATTERNS:
        if pat.search(cmd):
            return False, f"command_blocked:{pat.pattern[:40]}"
    return True, ""


# --------------------------------------------------------------------------- #
# Phase 28 — argv allow-list (from ARTEX). On top of the deny-list, operators
# may require that every simple command in the pipeline start with one of a
# whitelisted set of binaries. Shell wrappers (sudo / env / xargs / find -exec)
# never inherit the allow — each nested command must pass on its own.
# --------------------------------------------------------------------------- #
_SHELL_WRAPPERS = frozenset(("sudo", "env", "xargs", "nice", "ionice",
                             "nohup", "timeout", "stdbuf", "chroot",
                             "unshare", "flock", "doas"))

import re as _re
_SIMPLE_CMD_SPLIT = _re.compile(r"[;&|]+|\&\&|\|\||\n")
_SUBSHELL_RE = _re.compile(r"\$\(|\`|<\(|>\(")


def _first_token(cmd):
    """Return the first shell-token in a command fragment, after trimming
    leading whitespace. Env-var-setting prefixes (`FOO=bar cmd ...`) are
    skipped so `cmd` is the real first binary."""
    import shlex
    try:
        parts = shlex.split(cmd, posix=True)
    except ValueError:
        parts = cmd.strip().split()
    while parts and "=" in parts[0] and parts[0].split("=", 1)[0].isidentifier():
        parts = parts[1:]
    return parts[0] if parts else ""


def _simple_commands(cmd):
    """Split `cmd` on shell boundaries (;, &&, ||, |, newlines) and return
    the list of first-tokens. Walks through shell wrappers: `sudo nmap` or
    `env http_proxy=x nmap` both report `nmap`."""
    out = []
    for frag in _SIMPLE_CMD_SPLIT.split(cmd or ""):
        frag = frag.strip()
        if not frag:
            continue
        # Handle `find ... -exec CMD` — the real command is after -exec.
        if " -exec " in (" " + frag):
            tail = frag.split("-exec", 1)[1].strip()
            if tail.endswith("\\;") or tail.endswith(";"):
                tail = tail.rsplit(";", 1)[0]
            inner = _first_token(tail)
            if inner:
                out.append(inner)
            continue
        token = _first_token(frag)
        # Peel wrappers.
        while token in _SHELL_WRAPPERS:
            rest = frag.split(None, 1)
            if len(rest) < 2:
                break
            frag = rest[1]
            token = _first_token(frag)
        if token:
            out.append(token)
    return out


def _gate_argv_allowlist(step, allowed_bins):
    """Enforce: every simple command's first token must be in `allowed_bins`.
    Backtick/$()/<() subshell expansions are refused outright."""
    if not allowed_bins:
        return True, ""
    cmd = step.get("command", "")
    if _SUBSHELL_RE.search(cmd):
        return False, "argv_allowlist:subshell_not_permitted"
    for tok in _simple_commands(cmd):
        # Basename only — the allow-list is against binary names, not paths.
        bin_name = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if bin_name.lower() not in allowed_bins:
            return False, f"argv_not_allowed:{bin_name}"
    return True, ""


# --------------------------------------------------------------------------- #
# Phase 28 — dial-time scope re-check (from ARTEX ADR-002 via scope_guard.py).
# --------------------------------------------------------------------------- #
def _gate_dial_time_scope(step, roe_rules):
    """Delegates to scope_guard.check. No-op when the ROE has no CIDR-shaped
    in_scope entries. Returns (ok, reason)."""
    if not roe_rules:
        return True, ""
    try:
        import scope_guard
    except Exception:                                              # pragma: no cover
        return True, ""
    ok, reason, _resolved = scope_guard.check(step.get("command", ""),
                                              roe_rules)
    return ok, reason if not ok else ""


# --------------------------------------------------------------------------- #
# Phase 34 — SAFETY_CRITICAL_SLOTS (from Decepticon).
#
# The gate chain is contract. Every autopilot run MUST walk through every
# gate named here, in order. A refactor that drops one — even by accident —
# is a correctness regression that would otherwise pass tests silently
# (nothing "runs more than it should" until a gate IS what would have stopped
# it). We catch that at import time and again inside run() by cross-checking
# the gates tuple against this contract.
#
# The ONLY override is MIMIR_ALLOW_UNSAFE_GATES=1 — a documented, explicit
# opt-out intended for the few paths that construct a partial autopilot for
# dry-dev work. The env must be set deliberately; the error names it.
# --------------------------------------------------------------------------- #
class GateChainIncompleteError(RuntimeError):
    """The autopilot gate chain is missing a SAFETY_CRITICAL_SLOT. Set
    MIMIR_ALLOW_UNSAFE_GATES=1 to override (documented opt-out only)."""


_GATE_CHAIN_CONTRACT = (
    "_gate_institutional",
    "_gate_scope",
    "_gate_window",
    "_gate_forbidden_tech",
    "_gate_noise",
    "_gate_risk",
    "_gate_command_safety",
    "_gate_argv_allowlist",
    "_gate_dial_time_scope",
)


def _assert_gate_chain_intact(gate_names=None):
    """Enforce SAFETY_CRITICAL_SLOTS.

    Two checks, both overridable only by MIMIR_ALLOW_UNSAFE_GATES=1:
      1. Every name in `_GATE_CHAIN_CONTRACT` is present in THIS module and
         is callable. Catches: renamed-without-contract-update, deleted gate.
      2. If `gate_names` is given, every contract name appears in it.
         Catches: a hand-edited run()-local `gates` tuple with an entry
         dropped.
    """
    if os.environ.get("MIMIR_ALLOW_UNSAFE_GATES") == "1":
        return
    mod = sys.modules[__name__]
    missing = [name for name in _GATE_CHAIN_CONTRACT
               if not callable(getattr(mod, name, None))]
    if missing:
        raise GateChainIncompleteError(
            f"SAFETY_CRITICAL_SLOTS violated: missing or non-callable gate(s) "
            f"{missing!r} in autopilot. Set MIMIR_ALLOW_UNSAFE_GATES=1 to "
            f"override (documented opt-out only).")
    if gate_names is not None:
        provided = set(gate_names)
        omitted = [name for name in _GATE_CHAIN_CONTRACT
                   if name not in provided]
        if omitted:
            raise GateChainIncompleteError(
                f"SAFETY_CRITICAL_SLOTS violated: run() gate chain is missing "
                f"{omitted!r}. Set MIMIR_ALLOW_UNSAFE_GATES=1 to override "
                f"(documented opt-out only).")


# --------------------------------------------------------------------------- #
# Phase 34 — digest-bound approval (from Strix).
#
# The operator approves a SHA256 digest of exactly what will run. A step
# injected later — by a plan-mutating bug, a doctored engagement JSON, or
# a tampered ledger — changes the digest and fails the approval check.
# The computed hash is also recorded on every executed verdict so the
# tamper-evidence carries through to the report.
# --------------------------------------------------------------------------- #
def compute_plan_hash(steps):
    """SHA256 over the canonical (command, host, technique) triples of each
    step, in execution order. Order matters: reordering the plan changes
    the hash. Returns a 64-char hex digest."""
    canonical = [
        {"command": s.get("command", ""),
         "host":    s.get("host", ""),
         "technique_id": s.get("attack", "")}
        for s in (steps or [])]
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def emit_plan(engagement, path):
    """Write the plan file an operator reviews before approving. Returns
    the computed plan hash."""
    steps = _walk_step_commands(engagement)
    plan_hash = compute_plan_hash(steps)
    payload = {
        "plan_hash": plan_hash,
        "step_count": len(steps),
        "steps": [{"name": s.get("name", ""),
                   "host": s.get("host", ""),
                   "command": s.get("command", ""),
                   "technique_id": s.get("attack", ""),
                   "risk": s.get("risk", ""),
                   "noise": s.get("noise", 0),
                   "phase": s.get("phase", "")}
                  for s in steps],
        "ts": _now(),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return plan_hash


# --------------------------------------------------------------------------- #
# Executor
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# Phase 31 — nonce-tagged tool output (ARTEX untrusted-boundary pattern).
# Every subprocess spawn gets a fresh nonce; the verdict record carries it.
# A v3 LLM feedback loop that re-ingests tool output into a planner prompt
# must verify the nonce markers are present, so an LLM can't fake tool
# output in its own response. We ship the helpers now so the Fact ledger
# audit trail carries the nonce from day 1 of the next phase.
# --------------------------------------------------------------------------- #
_NONCE_BEGIN = "<<MIMIR_TOOL_OUTPUT:{}>>"
_NONCE_END   = "<<MIMIR_TOOL_OUTPUT_END:{}>>"


def _new_nonce():
    """Per-step fresh nonce (128-bit, hex). Safe to put in audit trail."""
    return secrets.token_hex(16)


def tag_stdout_for_llm(text, nonce):
    """Wrap `text` with begin/end nonce markers for LLM context ingestion.
    An LLM that generates fake tool output cannot know the nonce, so
    downstream verification can catch spoofed output."""
    if not nonce:
        return text or ""
    return (_NONCE_BEGIN.format(nonce) + "\n" + (text or "") +
            "\n" + _NONCE_END.format(nonce))


def verify_llm_output_is_tool_output(text, nonce):
    """Return (ok, stripped_text). ok=True only when BOTH begin+end markers
    with the correct nonce are present. Strips them before returning."""
    if not nonce or not text:
        return False, (text or "")
    begin = _NONCE_BEGIN.format(nonce)
    end   = _NONCE_END.format(nonce)
    if begin not in text or end not in text:
        return False, text
    # Pull the content between the markers; be lenient about surrounding
    # whitespace and about extra text after the end marker (chattier LLMs).
    start_idx = text.index(begin) + len(begin)
    end_idx   = text.index(end, start_idx)
    return True, text[start_idx:end_idx].strip("\r\n")


def _subprocess_run(cmd, timeout_s, cwd=None, env=None):
    """Spawn the shell command, capture output, enforce timeout. Returns
    (exit_code, stdout_tail, stderr_tail, elapsed_s). Never raises; on timeout
    the process is killed and exit_code = -9."""
    start = time.time()
    try:
        proc = subprocess.run(
            cmd, shell=True, capture_output=True, text=True,
            timeout=timeout_s, cwd=cwd,
            env=env or os.environ.copy(), check=False,
            errors="replace",
        )
        rc = proc.returncode
        so = (proc.stdout or "")[-4000:]
        se = (proc.stderr or "")[-2000:]
    except subprocess.TimeoutExpired as exc:
        rc = -9
        so = (exc.stdout or b"")[-4000:].decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")[-4000:]
        se = f"TIMEOUT after {timeout_s}s: killed"
    except Exception as exc:                                       # pragma: no cover
        rc = -1
        so = ""
        se = f"spawn failure: {exc}"
    return rc, so, se, round(time.time() - start, 2)


# --------------------------------------------------------------------------- #
# Main run
# --------------------------------------------------------------------------- #
def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _emit(stream, msg):
    """Write a user-visible progress line + flush, so an operator tail -f's log."""
    print(msg, file=stream, flush=True)


def _color(code, s, colorize):
    return f"\033[{code}m{s}\033[0m" if colorize else s


def _write_jsonl(path, record):
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:                                                # pragma: no cover
        pass


def _write_fact(db_path, engagement_id, record):
    """Phase 28 — append one immutable Fact per verdict. No-op when db_path
    is falsy. Fact kind mirrors the verdict; data carries the whole record."""
    if not db_path:
        return
    try:
        import fact_ledger
        fact_ledger.record(
            db_path=db_path, engagement_id=(engagement_id or ""),
            kind=record.get("verdict", "autopilot_step"),
            data=record, source="autopilot",
            from_fact_ids=[])
    except Exception:                                              # pragma: no cover
        pass


def _resume_set(resume_path):
    """Return the set of step identifiers that executed successfully in a prior
    run (so we skip them). Identifier shape is `name + host + command` hash."""
    import hashlib
    done = set()
    if not resume_path or not os.path.exists(resume_path):
        return done
    try:
        with open(resume_path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                if r.get("verdict") in ("executed_ok", "dry_run"):
                    key = hashlib.sha1((r.get("name", "") + r.get("host", "")
                                        + r.get("command", "")).encode("utf-8")).hexdigest()
                    done.add(key)
    except OSError:                                                # pragma: no cover
        pass
    return done


def _step_key(step):
    import hashlib
    return hashlib.sha1(
        (step.get("name", "") + step.get("host", "") + step.get("command", ""))
        .encode("utf-8")).hexdigest()


def run(engagement, *, roe_rules=None,
        accept_risk=None, noise_ceiling=DEFAULT_NOISE_CEILING,
        max_steps=DEFAULT_MAX_STEPS, timeout_s=DEFAULT_TIMEOUT_S,
        dry_run=False, confirm=False,
        log_path=None, ledger_db=None,
        only_phases=None, resume_path=None,
        on_progress=None, colorize=False,
        allowed_bins=None, budget_tokens=DEFAULT_BUDGET_TOKENS,
        budget_turns=DEFAULT_BUDGET_TURNS, fact_db=None,
        engagement_id=None, approve_plan_hash=None):
    """Run the staged plan under the gate chain. Returns the full result list.

    Phase 28 adds four autonomous-mode hardenings:
      * allowed_bins — set of permitted binary names (argv allow-list);
        None/empty means "no argv restriction".
      * budget_tokens / budget_turns — cumulative caps across the run;
        0 means unbounded.
      * fact_db — path to a Fact-ledger SQLite; each verdict appends one
        immutable Fact (fact_ledger.py).
      * approver attribution — every record now carries `approved_by`
        (rule | human | model | system | dry_run).

    Phase 34 adds digest-bound approval:
      * approve_plan_hash — if set, the computed plan hash (over
        (command, host, technique) of each step, in order) must match.
        Mismatch aborts the run with verdict `aborted_plan_hash_mismatch`.
        When the hash matches, every executed record carries
        `plan_hash_approved` so the audit trail is tamper-evident.
    """
    accept = frozenset(accept_risk) if accept_risk else DEFAULT_RISK_ACCEPT
    only_phases = set(only_phases) if only_phases else None
    allowed = frozenset(b.lower() for b in (allowed_bins or []) if b)
    budget_turns_remaining = budget_turns if budget_turns and budget_turns > 0 else None
    budget_tokens_remaining = budget_tokens if budget_tokens and budget_tokens > 0 else None
    results = []
    steps = _walk_step_commands(engagement)
    done_keys = _resume_set(resume_path)

    # Phase 34 — digest-bound approval. Compute the plan hash up-front so
    # we can both (a) reject on mismatch and (b) stamp it on every verdict
    # when approved. Computed even when no approval is required (cheap +
    # useful for observability).
    plan_hash = compute_plan_hash(steps)
    if approve_plan_hash is not None and approve_plan_hash != plan_hash:
        rec = {"i": 0, "verdict": "aborted_plan_hash_mismatch",
               "reason": "plan_hash_mismatch",
               "expected_plan_hash": approve_plan_hash,
               "computed_plan_hash": plan_hash,
               "step_count": len(steps),
               "ts": _now(), "approved_by": "rule"}
        _write_jsonl(log_path, rec)
        _write_fact(fact_db, engagement_id, rec)
        if on_progress:
            on_progress(rec)
        summary = {"ts_end": _now(), "started": 0,
                   "verdicts": {"aborted_plan_hash_mismatch": 1},
                   "aborted": True, "aborted_by": "plan_hash_mismatch",
                   "total_steps": len(steps),
                   "plan_hash": plan_hash,
                   "expected_plan_hash": approve_plan_hash}
        _emit(sys.stderr, _color("1;31",
                                 f"[autopilot] ABORT plan hash mismatch: "
                                 f"expected={approve_plan_hash[:16]}… "
                                 f"computed={plan_hash[:16]}…",
                                 colorize))
        _write_jsonl(log_path, {"summary": summary})
        return {"summary": summary, "results": [rec]}

    pacing_s = 0
    try:
        import opsec
        # Use the stealthiest profile the ceiling implies for pacing.
        profile = "stealth" if noise_ceiling <= 3 else "normal" if noise_ceiling <= 7 else "aggressive"
        pacing_s = opsec.pacing_seconds(profile)
    except Exception:                                              # pragma: no cover
        pass

    # Headline
    headline = (f"[autopilot] {len(steps)} staged step(s) in plan  ·  "
                f"ceiling={noise_ceiling}  accept={','.join(sorted(accept))}  "
                f"max_steps={max_steps}  timeout={timeout_s}s"
                f"{'  DRY-RUN' if dry_run else ''}")
    _emit(sys.stderr, _color("1;33", headline, colorize))

    started = 0
    aborted = False
    # Phase 29 — cancel-cause attribution. aborted_by is set on exit.
    aborted_by = None

    def _handle_sigint(signum, frame):
        nonlocal aborted, aborted_by
        aborted = True
        aborted_by = "human_sigint"
        _emit(sys.stderr, _color("1;31",
                                 "[autopilot] SIGINT — aborting; current step still finishing",
                                 colorize))

    try:
        signal.signal(signal.SIGINT, _handle_sigint)
    except (ValueError, OSError):                                  # pragma: no cover
        pass

    for i, step in enumerate(steps, 1):
        if aborted:
            break
        if started >= max_steps:
            results.append({"i": i, "name": step["name"],
                            "verdict": "skipped_max_steps", "ts": _now(),
                            "approved_by": "rule"})
            break
        if only_phases and step["phase"] not in only_phases:
            continue
        key = _step_key(step)
        if key in done_keys:
            results.append({"i": i, "name": step["name"], "host": step["host"],
                            "command": step["command"], "verdict": "skipped_resume",
                            "ts": _now(), "approved_by": "system"})
            continue

        # ---- budget check (loop-wide, pre-flight before the gate chain) ----
        if budget_turns_remaining is not None and budget_turns_remaining <= 0:
            rec = {"i": i, "name": step["name"], "host": step["host"],
                   "command": step["command"], "verdict": "skipped_budget",
                   "reason": "budget_turns_exhausted", "ts": _now(),
                   "approved_by": "rule"}
            results.append(rec); _write_jsonl(log_path, rec)
            _write_fact(fact_db, engagement_id, rec)
            if on_progress:
                on_progress(rec)
            aborted = True; aborted_by = "budget_turns"
            break
        if budget_tokens_remaining is not None and budget_tokens_remaining <= 0:
            rec = {"i": i, "name": step["name"], "host": step["host"],
                   "command": step["command"], "verdict": "skipped_budget",
                   "reason": "budget_tokens_exhausted", "ts": _now(),
                   "approved_by": "rule"}
            results.append(rec); _write_jsonl(log_path, rec)
            _write_fact(fact_db, engagement_id, rec)
            if on_progress:
                on_progress(rec)
            aborted = True; aborted_by = "budget_tokens"
            break

        # ---- gate chain ----  (verdict is canonical; reason keeps the detail)
        gates = (
            ("skipped_institutional",       _gate_institutional,  (step,)),
            ("skipped_scope",               _gate_scope,          (step, roe_rules)),
            ("skipped_window",              _gate_window,         (roe_rules,)),
            ("skipped_forbidden_technique", _gate_forbidden_tech, (step, roe_rules)),
            ("skipped_noise",               _gate_noise,          (step, noise_ceiling)),
            ("skipped_risk",                _gate_risk,           (step, accept)),
            ("skipped_command",             _gate_command_safety, (step,)),
            # Phase 28 — argv allow-list AFTER the deny-list.
            ("skipped_argv_not_allowed",    _gate_argv_allowlist, (step, allowed)),
            # Phase 28 — dial-time DNS scope re-check (ARTEX ADR-002).
            ("skipped_scope_drift",         _gate_dial_time_scope,(step, roe_rules)),
        )
        # Phase 34 — SAFETY_CRITICAL_SLOTS: re-validate the gate chain on
        # the first step so a hand-edited tuple that dropped an entry is
        # caught here, not after the plan already fired. Idempotent after
        # the first successful check within a run.
        if i == 1:
            _assert_gate_chain_intact(
                gate_names=[g[1].__name__ for g in gates])
        gated = False
        for verdict, gate, gargs in gates:
            ok, reason = gate(*gargs)
            if not ok:
                rec = {"i": i, "name": step["name"], "host": step["host"],
                       "command": step["command"], "verdict": verdict,
                       "reason": reason, "ts": _now(),
                       "approved_by": "rule"}
                results.append(rec)
                _write_jsonl(log_path, rec)
                _write_fact(fact_db, engagement_id, rec)
                if on_progress:
                    on_progress(rec)
                _emit(sys.stderr, _color("2;33", f"  [{i:>3}] SKIP {step['name'][:48]:<48}  "
                                                  f"({reason})", colorize))
                gated = True
                break
        if not gated:
            # ---- gates passed; confirm + fire ----
            approved_by = "rule"      # default: gate chain passed on its own
            if confirm and not dry_run and sys.stdin.isatty():
                _emit(sys.stdout, _color("1;36",
                                         f"\n[{i}/{len(steps)}] About to run (host={step['host']}, "
                                         f"risk={step['risk']}, noise={step['noise']}):",
                                         colorize))
                _emit(sys.stdout, f"    $ {step['command']}")
                sys.stdout.write("    continue? [y/N] "); sys.stdout.flush()
                try:
                    reply = input().strip().lower()
                except (EOFError, KeyboardInterrupt):
                    reply = "n"
                if reply not in ("y", "yes"):
                    rec = {"i": i, "name": step["name"], "host": step["host"],
                           "command": step["command"],
                           "verdict": "skipped_user_declined", "ts": _now(),
                           "approved_by": "human"}
                    results.append(rec); _write_jsonl(log_path, rec)
                    _write_fact(fact_db, engagement_id, rec)
                    continue
                approved_by = "human"

            if dry_run:
                # Nonce even on dry-run so audit continuity holds.
                rec = {"i": i, "name": step["name"], "host": step["host"],
                       "command": step["command"], "verdict": "dry_run", "ts": _now(),
                       "approved_by": "system",
                       "io_nonce": _new_nonce(),
                       "plan_hash": plan_hash}
                if approve_plan_hash is not None:
                    rec["plan_hash_approved"] = plan_hash
                results.append(rec); _write_jsonl(log_path, rec)
                _write_fact(fact_db, engagement_id, rec)
                if on_progress:
                    on_progress(rec)
                _emit(sys.stderr, _color("2;36",
                                         f"  [{i:>3}] DRY  {step['name'][:48]:<48}  "
                                         f"$ {step['command'][:70]}", colorize))
                continue

            # Pacing between loud steps (OPSEC profile)
            if pacing_s and step["noise"] >= 4 and started > 0:
                time.sleep(min(pacing_s, 30))

            # Phase 31 — per-step nonce. Audited on the verdict + Fact;
            # reusable later when LLM re-ingests tool output.
            nonce = _new_nonce()
            rc, so, se, elapsed = _subprocess_run(step["command"], timeout_s)
            verdict = ("executed_ok" if rc == 0
                       else "timeout" if rc == -9
                       else "executed_nonzero")
            rec = {"i": i, "name": step["name"], "host": step["host"],
                   "command": step["command"], "verdict": verdict,
                   "exit_code": rc, "elapsed_s": elapsed,
                   "stdout_tail": so[-800:], "stderr_tail": se[-600:],
                   "ts": _now(),
                   "risk": step["risk"], "noise": step["noise"],
                   "attack": step["attack"], "phase": step["phase"],
                   "approved_by": approved_by,
                   "io_nonce": nonce,
                   "plan_hash": plan_hash}
            if approve_plan_hash is not None:
                rec["plan_hash_approved"] = plan_hash
            results.append(rec); _write_jsonl(log_path, rec)
            _write_fact(fact_db, engagement_id, rec)
            # Phase 28 — consume budget. One subprocess run = one turn;
            # no cheap way to count tokens for non-LLM tools, so we
            # approximate with elapsed-seconds-based rough spend when the
            # operator sets a token budget.
            if budget_turns_remaining is not None:
                budget_turns_remaining -= 1
            if budget_tokens_remaining is not None:
                # Approximate: 100 tokens per second of wall time. This is
                # a cost ceiling, not a billing metric — operators who want
                # tight accounting should set --budget-turns instead.
                budget_tokens_remaining -= int(elapsed * 100)
            if on_progress:
                on_progress(rec)
            colour = ("1;32" if verdict == "executed_ok"
                      else "1;31" if verdict == "timeout"
                      else "1;33")
            _emit(sys.stderr, _color(colour,
                                     f"  [{i:>3}] {verdict.upper():<17} "
                                     f"{step['name'][:40]:<40}  "
                                     f"rc={rc}  {elapsed}s", colorize))
            started += 1

    # ---- summary ----
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    summary = {"ts_end": _now(), "started": started, "verdicts": counts,
               "aborted": aborted, "aborted_by": aborted_by,
               "total_steps": len(steps),
               "plan_hash": plan_hash}
    if approve_plan_hash is not None:
        summary["plan_hash_approved"] = plan_hash
    _emit(sys.stderr, "")
    _emit(sys.stderr, _color("1;33",
                             f"[autopilot] done  started={started}  "
                             + "  ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                             + (f"  (aborted)" if aborted else ""), colorize))
    _write_jsonl(log_path, {"summary": summary})

    if ledger_db:
        try:
            _write_ledger(ledger_db, summary, results)
        except Exception as exc:                                   # pragma: no cover
            _emit(sys.stderr, f"[autopilot] ledger write failed: {exc}")

    return {"summary": summary, "results": results}


# --------------------------------------------------------------------------- #
# Ledger integration — new tables, co-located with the engagement ledger DB.
# --------------------------------------------------------------------------- #
_LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS autopilot_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, started INT, aborted INT,
  total_steps INT, verdicts_json TEXT);
CREATE TABLE IF NOT EXISTS autopilot_log(
  run_id INT, i INT, ts TEXT, name TEXT, host TEXT, command TEXT,
  verdict TEXT, exit_code INT, elapsed_s REAL, stdout_tail TEXT,
  stderr_tail TEXT, risk TEXT, noise INT, attack TEXT, phase TEXT);
"""


def _write_ledger(db_path, summary, results):
    import sqlite3
    con = sqlite3.connect(db_path, isolation_level=None)
    try:
        con.executescript(_LEDGER_SCHEMA)
        cur = con.execute(
            "INSERT INTO autopilot_runs(ts,started,aborted,total_steps,verdicts_json) "
            "VALUES(?,?,?,?,?)",
            (summary["ts_end"], summary["started"], int(bool(summary["aborted"])),
             summary["total_steps"], json.dumps(summary["verdicts"])))
        run_id = cur.lastrowid
        con.executemany(
            "INSERT INTO autopilot_log(run_id,i,ts,name,host,command,verdict,"
            "exit_code,elapsed_s,stdout_tail,stderr_tail,risk,noise,attack,phase) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(run_id, r.get("i"), r.get("ts", ""), r.get("name", ""),
              r.get("host", ""), r.get("command", ""), r.get("verdict", ""),
              r.get("exit_code"), r.get("elapsed_s"),
              r.get("stdout_tail", ""), r.get("stderr_tail", ""),
              r.get("risk", ""), r.get("noise"), r.get("attack", ""),
              r.get("phase", "")) for r in results])
    finally:
        con.close()


# --------------------------------------------------------------------------- #
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mimir-autopilot",
        description="Run the Mimir-staged plan automatically — gate-chained, "
                    "noise-aware, resumable. Opt-in only.")
    ap.add_argument("engagement", help="engagement JSON (mimir-cli --emit-json)")
    ap.add_argument("--roe", help="ROE yaml side-car (roe.py format)")
    ap.add_argument("--accept-risk",
                    help="comma-separated risk tags to run (default: safe)")
    ap.add_argument("--noise-ceiling", type=int, default=DEFAULT_NOISE_CEILING,
                    help=f"max noise score to run (0-10, default {DEFAULT_NOISE_CEILING})")
    ap.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS,
                    help=f"hard cap on executed steps (default {DEFAULT_MAX_STEPS})")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S,
                    help=f"per-step subprocess timeout seconds (default {DEFAULT_TIMEOUT_S})")
    ap.add_argument("--dry-run", action="store_true",
                    help="print what would run; fire nothing")
    ap.add_argument("--confirm", action="store_true",
                    help="interactive y/N per step before fire")
    ap.add_argument("--log", metavar="FILE",
                    help="write per-step JSONL log here (also useful with --resume)")
    ap.add_argument("--ledger", metavar="DB",
                    help="persist the run into the engagement ledger (autopilot_* tables)")
    ap.add_argument("--only-phase", action="append",
                    help="restrict to one or more phases (repeatable)")
    ap.add_argument("--resume", metavar="FILE",
                    help="skip steps that executed_ok / dry_run in the prior log")
    ap.add_argument("--yes-i-am-authorized", action="store_true",
                    help="mandatory confirmation that this engagement is authorized")
    ap.add_argument("--loop", type=int, metavar="N", default=0,
                    help="Autopilot v2 — run the observe-decide-run loop for N "
                         "iterations (parses each step's output + merges new "
                         "intel back into the engagement before the next pass). "
                         "0 = v1 one-pass (default).")
    ap.add_argument("--loop-log", metavar="FILE",
                    help="v2 only: per-iteration JSONL audit log")
    ap.add_argument("--lessons", metavar="DB",
                    help="v2 only: apply lessons.py bias when re-ranking")
    # Phase 28 — autonomous-mode hardening knobs.
    ap.add_argument("--allow-bin", action="append", metavar="BIN", default=[],
                    help="argv allow-list: permitted binary name (repeatable). "
                         "Without any, the engine runs under the deny-list "
                         "only; with one or more, every simple command in a "
                         "pipeline must start with a listed binary.")
    ap.add_argument("--budget-tokens", type=int, default=DEFAULT_BUDGET_TOKENS,
                    help="cumulative token budget (0 = unbounded; approximated "
                         "as 100 tokens / second of wall time)")
    ap.add_argument("--budget-turns", type=int, default=DEFAULT_BUDGET_TURNS,
                    help="cumulative subprocess-turn budget (0 = unbounded)")
    ap.add_argument("--fact-db", metavar="FILE",
                    help="append-only Fact ledger SQLite path (fact_ledger.py)")
    # Phase 34 — digest-bound approval (Strix pattern).
    ap.add_argument("--emit-plan", metavar="FILE",
                    help="compute the SHA256 plan hash, write {plan_hash, steps} "
                         "JSON to FILE, and exit 0. Nothing is executed.")
    ap.add_argument("--approve-plan-hash", metavar="HASH",
                    help="require the computed plan hash to equal HASH before "
                         "running. Mismatch aborts (exit 2). The approved hash "
                         "is stamped on every executed verdict.")
    args = ap.parse_args(argv)

    # Phase 34 — --emit-plan is operator-review only; no execution, so
    # --yes-i-am-authorized isn't required (preview the plan before approving).
    # Every other path still requires it.
    if not args.emit_plan and not args.yes_i_am_authorized:
        print("[autopilot] refuse: pass --yes-i-am-authorized to confirm the "
              "engagement is in authorised scope.", file=sys.stderr)
        return 2

    with open(args.engagement, encoding="utf-8") as fh:
        engagement = json.load(fh)

    if args.emit_plan:
        plan_hash = emit_plan(engagement, args.emit_plan)
        print(f"[autopilot] plan hash: {plan_hash}  "
              f"(written to {args.emit_plan})", file=sys.stderr)
        return 0

    rules = None
    if args.roe:
        try:
            import roe
            rules = roe.load(args.roe)
        except Exception as exc:
            print(f"[autopilot] ROE load failed ({exc}); running with "
                  f"institutional-TLD block only.", file=sys.stderr)

    accept = [t.strip().lower() for t in (args.accept_risk or "safe").split(",") if t.strip()]
    # Phase 28 — argv allow-list from --allow-bin or env.
    allowed = list(args.allow_bin or [])
    env_bins = os.environ.get("MIMIR_AUTOPILOT_ALLOWED_BINS", "")
    if env_bins:
        allowed += [b.strip() for b in env_bins.split(",") if b.strip()]
    if args.loop and args.loop > 0:
        # Dispatch to Autopilot v2 — observe-decide-run loop. Same safety args.
        import autopilot_loop
        v1_kwargs = {
            "roe_rules": rules, "accept_risk": accept,
            "noise_ceiling": args.noise_ceiling, "max_steps": args.max_steps,
            "timeout_s": args.timeout, "dry_run": args.dry_run,
            "log_path": args.log, "ledger_db": args.ledger,
            "only_phases": args.only_phase,
            "allowed_bins": allowed,
            "budget_tokens": args.budget_tokens,
            "budget_turns": args.budget_turns,
            "fact_db": args.fact_db,
            "approve_plan_hash": args.approve_plan_hash,
        }
        summary = autopilot_loop.run_loop(
            engagement, max_iterations=args.loop,
            autopilot_kwargs=v1_kwargs,
            engagement_path=args.engagement if not args.dry_run else None,
            loop_log_path=args.loop_log, lessons_db=args.lessons,
            colorize=sys.stderr.isatty())
        print(f"[autopilot] loop done  iterations={summary['iterations']}  "
              f"merged_hosts={summary['merged_hosts']}  "
              f"merged_services={summary['merged_services']}  "
              f"merged_findings={summary['merged_findings']}",
              file=sys.stderr)
        return 0
    out = run(engagement,
              roe_rules=rules,
              accept_risk=accept,
              noise_ceiling=args.noise_ceiling,
              max_steps=args.max_steps,
              timeout_s=args.timeout,
              dry_run=args.dry_run,
              confirm=args.confirm,
              log_path=args.log,
              ledger_db=args.ledger,
              only_phases=args.only_phase,
              resume_path=args.resume,
              colorize=sys.stderr.isatty(),
              allowed_bins=allowed,
              budget_tokens=args.budget_tokens,
              budget_turns=args.budget_turns,
              fact_db=args.fact_db,
              approve_plan_hash=args.approve_plan_hash)
    # Phase 34 — plan-hash mismatch gets its own exit code (2) so operators
    # scripting approvals can distinguish "approval failed" from "SIGINT".
    if out["summary"].get("aborted_by") == "plan_hash_mismatch":
        return 2
    return 0 if not out["summary"]["aborted"] else 130


# --------------------------------------------------------------------------- #
# Phase 34 — SAFETY_CRITICAL_SLOTS: fires on every import of this module.
# If a future refactor deletes or renames a gate function, autopilot refuses
# to load. Override: MIMIR_ALLOW_UNSAFE_GATES=1 (documented opt-out).
# --------------------------------------------------------------------------- #
_assert_gate_chain_intact()


if __name__ == "__main__":
    sys.exit(main())
