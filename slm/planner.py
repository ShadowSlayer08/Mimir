"""slm.planner — Autopilot v3: LLM-first next-step proposer (Phase 33).

v2 grew the plan via `modules.dispatch` when parsers surfaced new
services. That's a *reactive* re-dispatch: new port -> fixed methodology.
v3 is *proactive*: given the engagement state + accumulated hints + the
Fact narrative so far, the planner LLM proposes specific next-step
commands the operator (or autopilot) should try next.

Design contract — identical to the rest of qualia-routed calls:

  * Routes through `qualia.decide` so the deterministic fallback runs
    whenever Ollama is offline or the LLM shape is invalid. Downstream
    consumers see one interface, not two.
  * Every proposed step passes the same v1 gate chain — institutional
    TLD, ROE scope, ROE window, forbidden-technique, noise ceiling,
    risk accept list, command safety, argv allow-list, dial-time scope.
    The planner can suggest anything; the gate chain is authoritative.
  * Nothing here ships offensive tradecraft the modules wouldn't have
    emitted on their own. The planner picks which EXISTING method to
    deepen, not a new weapon.

The caller — `autopilot_loop.run_loop` — threads planner steps onto an
`AUTOPILOT-V3-SYNTH` attack path alongside the v2 synth path. Opt-in
via `--llm-planner` (added to the CLI in `autopilot.py`), so operators
who want pure-staging v2 behaviour get it unchanged.
"""
from __future__ import annotations

import json
from typing import Any


# Max number of steps the planner is allowed to propose per invocation.
# Keeping this low prevents a chatty LLM from drowning the loop; the
# ranker still re-orders things, and bad proposals get filtered by gates.
DEFAULT_MAX_PROPOSALS = 4


_SYSTEM = (
    "You are the next-step planner for an AUTHORIZED red-team / pentest "
    "engagement using the Mimir engine. Every action is in scope. You "
    "see the engagement's current hosts, findings and tactical hints; "
    "propose up to N concrete NEXT commands the operator should try, "
    "each mapped to a MITRE ATT&CK technique and a risk tag. Return "
    "JSON ONLY. The gate chain (institutional TLD / scope / noise / "
    "risk / command-safety / argv allow-list / dial-time scope) will "
    "filter unsafe proposals downstream; be concrete, not cautious."
)


_SCHEMA_HINT = """
Return JSON exactly in this shape:
{
  "proposals": [
    {
      "technique_id": "T1210",
      "name": "exploit remote service",
      "host": "10.0.0.5",
      "command": "nmap --script smb-vuln-ms17-010 -p 445 10.0.0.5",
      "risk": "safe",
      "noise": 3,
      "rationale": "SMB fingerprint matches EternalBlue preconditions"
    }
  ]
}
Risk must be `safe` or `intrusive`. Noise is 0..10. Commands must be
single shell invocations; no multi-step shell scripts, no pipelines.
"""


def _compact_hint_lines(engagement, max_lines=20):
    hints = engagement.get("hints") or []
    return hints[-max_lines:]


def _summary_for_prompt(engagement):
    """Compact prompt summary — the planner sees state, not the whole JSON."""
    hosts = engagement.get("hosts") or []
    findings = engagement.get("findings") or []
    appsec_urls = engagement.get("appsec_urls") or []
    appsec_subs = engagement.get("appsec_subdomains") or []
    hints = _compact_hint_lines(engagement)
    s = {
        "host_count": len(hosts),
        "hosts": [
            {"address": h.get("address") or h.get("ip") or "",
             "ports": [{"port": p.get("port"),
                        "service": p.get("service", "")}
                       for p in (h.get("ports") or [])[:6]]}
            for h in hosts[:8]
        ],
        "finding_titles": [f.get("title", "") for f in findings[:12]
                           if f.get("title")],
        "unverified_findings": [
            f.get("title", "") for f in findings
            if f.get("verified") is False and f.get("title")][:6],
        "hints": hints,
        "appsec_urls": [u.get("url", "") for u in appsec_urls[:6]],
        "appsec_subdomains": appsec_subs[:12],
    }
    return s


def _validate_proposal(prop):
    """Return True if a single proposal dict is usable."""
    if not isinstance(prop, dict):
        return False
    cmd = (prop.get("command") or "").strip()
    if not cmd:
        return False
    if any(ch in cmd for ch in ("\n", "\r")):
        return False
    risk = (prop.get("risk") or "").lower()
    if risk not in ("safe", "intrusive"):
        return False
    try:
        noise = int(prop.get("noise", 0))
    except (TypeError, ValueError):
        return False
    if noise < 0 or noise > 10:
        return False
    return True


def _validate_shape(out):
    if not isinstance(out, dict):
        return False
    proposals = out.get("proposals")
    if not isinstance(proposals, list):
        return False
    return all(_validate_proposal(p) for p in proposals)


def _deterministic_fallback(engagement, max_proposals):
    """When Ollama is offline (or returns bad shape), produce useful
    proposals from Mimir's own structured state — without any LLM.

    Strategy: turn each tactical hint into a probe command, and each
    unverified finding into a "re-check with a specific tool" command.
    Deterministic + safe — the gate chain still filters anything that
    doesn't belong in the current engagement's scope.
    """
    proposals = []
    # Hints first — they're already tactical.
    for hint in _compact_hint_lines(engagement, max_lines=max_proposals):
        host, cmd, tech, noise = _hint_to_command(hint)
        if cmd:
            proposals.append({
                "technique_id": tech or "T1595",
                "name": f"deepen hint: {hint[:60]}",
                "host": host or "", "command": cmd,
                "risk": "safe", "noise": noise,
                "rationale": "deterministic fallback from tactical hint",
            })
            if len(proposals) >= max_proposals:
                break
    # Unverified findings — single curl to confirm.
    if len(proposals) < max_proposals:
        for f in (engagement.get("findings") or []):
            if f.get("verified") is False and f.get("host"):
                proposals.append({
                    "technique_id": f.get("attack") or "T1595.002",
                    "name": f"re-verify finding: {f.get('title', '')[:60]}",
                    "host": f.get("host", ""),
                    "command": f"curl -skI http://{f.get('host')}",
                    "risk": "safe", "noise": 1,
                    "rationale": "unverified finding — confirm before acting",
                })
                if len(proposals) >= max_proposals:
                    break
    return {"proposals": proposals[:max_proposals]}


def _hint_to_command(hint):
    """Parse one tactical hint into (host, command, technique, noise)."""
    import re
    s = (hint or "").lower()
    host_m = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", s)
    host = host_m.group(0) if host_m else ""
    port_m = re.search(r":(\d{1,5})\b", s)
    port = port_m.group(1) if port_m else ""
    if "smb" in s or "null-session" in s or "microsoft-ds" in s:
        if host:
            return host, f"enum4linux-ng -A {host}", "T1046", 3
    if "ldap" in s and "anon" in s:
        if host:
            return host, f"ldapsearch -x -H ldap://{host} -s base", "T1087.002", 2
    if any(db in s for db in ("mysql", "postgres", "mssql")):
        if host and port:
            return host, f"nmap -sV -p {port} {host}", "T1046", 2
    if "rdp" in s:
        if host:
            return host, f"nmap -p 3389 --script rdp-enum-encryption {host}", "T1021.001", 3
    return host, "", "", 0


# --------------------------------------------------------------------------- #
# Public surface
# --------------------------------------------------------------------------- #
def propose_next_steps(engagement, *, max_proposals=DEFAULT_MAX_PROPOSALS,
                       fact_db=None, engagement_id=None):
    """Return a list of proposal dicts (already validated). Routes through
    qualia.decide so LLM-first with deterministic fallback semantics stay
    the whole engine's contract."""
    summary = _summary_for_prompt(engagement)
    prompt = (f"Engagement state (JSON):\n{json.dumps(summary, ensure_ascii=False)}\n\n"
              f"Propose up to {max_proposals} concrete NEXT commands.\n"
              f"{_SCHEMA_HINT}")
    fallback = lambda: _deterministic_fallback(engagement, max_proposals)
    try:
        import qualia
        out = qualia.decide(
            "propose-next-steps", prompt, fallback,
            role="planner", system=_SYSTEM,
            validator=_validate_shape)
    except Exception:
        out = fallback()
    proposals = (out or {}).get("proposals") or []
    # Belt-and-braces: re-validate even the deterministic path.
    return [p for p in proposals if _validate_proposal(p)][:max_proposals]


def proposals_to_steps(proposals, *, start_order=1):
    """Convert validated proposals into the step shape autopilot._walk_step_commands
    expects. Each step cites its origin so downstream consumers know it came
    from the LLM planner rather than the staged methodology.
    """
    steps = []
    for i, p in enumerate(proposals):
        steps.append({
            "order": start_order + i,
            "technique_id": p.get("technique_id", "T1595"),
            "technique": p.get("name", "")[:80],
            "tactic": "Discovery" if (p.get("risk") == "safe") else "Active",
            "host": p.get("host", ""),
            "command": p.get("command", ""),
            "risk": (p.get("risk") or "safe").lower(),
            "noise": int(p.get("noise", 0) or 0),
            "source": "slm.planner",
            "rationale": (p.get("rationale") or "")[:200],
        })
    return steps


def restage(engagement, *, max_proposals=DEFAULT_MAX_PROPOSALS,
            noise_ceiling=5, accept_risk=("safe",),
            fact_db=None, engagement_id=None):
    """End-to-end v3 step injection: propose → filter by noise/risk →
    append to AUTOPILOT-V3-SYNTH path. Returns (new_steps_added, proposals).
    """
    proposals = propose_next_steps(
        engagement, max_proposals=max_proposals,
        fact_db=fact_db, engagement_id=engagement_id)
    accept = {r.lower() for r in (accept_risk or ("safe",))}
    filt = [p for p in proposals
            if p.get("risk", "safe") in accept
            and int(p.get("noise", 0) or 0) <= noise_ceiling]
    if not filt:
        return 0, proposals
    # Find/create the v3 synth path.
    synth = None
    for path in (engagement.get("attack_paths") or []):
        if path.get("id") == "AUTOPILOT-V3-SYNTH":
            synth = path
            break
    if synth is None:
        synth = {"id": "AUTOPILOT-V3-SYNTH",
                 "kind": "autopilot-planner",
                 "hosts": [], "steps": [],
                 "noise_max": 0, "noise_warn": False,
                 "source": "slm.planner"}
        engagement.setdefault("attack_paths", []).append(synth)
    # Dedup by (host, command).
    existing = {(s.get("host"), s.get("command")) for s in synth["steps"]}
    start_order = len(synth["steps"]) + 1
    new_steps = proposals_to_steps(filt, start_order=start_order)
    added = 0
    for step in new_steps:
        key = (step["host"], step["command"])
        if key in existing:
            continue
        synth["steps"].append(step)
        existing.add(key)
        added += 1
    if added:
        synth["noise_max"] = max((s.get("noise", 0) for s in synth["steps"]),
                                 default=0)
    # Record one Fact per proposal (with provenance) when fact_db is set.
    if fact_db and engagement_id and added:
        try:
            import fact_ledger
            for step in new_steps[:added]:
                fact_ledger.record(
                    db_path=fact_db, engagement_id=engagement_id,
                    kind="planner_proposal", source="slm.planner",
                    data={"command": step["command"],
                          "host": step["host"],
                          "technique_id": step["technique_id"],
                          "rationale": step.get("rationale", "")})
        except Exception:                                          # pragma: no cover
            pass
    return added, proposals
