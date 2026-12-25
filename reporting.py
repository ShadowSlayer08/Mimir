#!/usr/bin/env python3
"""
reporting.py — engagement report (Markdown / HTML) + MITRE ATT&CK Navigator layer.

Authorized / lab / CTF use only.

Turns the pipeline output (inventory + findings + per-service methodology + staged
attack paths) into a single hand-off artifact, and emits an ATT&CK Navigator JSON
layer (https://mitre-attack.github.io/attack-navigator/) scored by how often each
technique shows up across the staged paths and module methodology.
"""
from __future__ import annotations

import html
import json
import re

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_ATT = re.compile(r"^T\d{4}(\.\d{3})?$")


# --------------------------------------------------------------------------- #
# ATT&CK Navigator layer
# --------------------------------------------------------------------------- #
def navigator_layer(modules, paths, name="Pentest Engine — staged techniques"):
    """Enterprise-ATT&CK Navigator layer. Score = occurrences across paths+methodology.

    ICS techniques (T0####) are a different ATT&CK domain and are omitted here.
    """
    counts, comments = {}, {}

    def add(tid, why):
        if not _ATT.match(tid or "") or tid.startswith("T0"):
            return
        counts[tid] = counts.get(tid, 0) + 1
        comments.setdefault(tid, set()).add(why)

    for p in paths:
        for s in p.get("steps", []):
            add(s.get("technique_id", ""), p.get("kind", "path"))
    for m in modules:
        for t in m.get("techniques", []):
            add(t, m.get("module", "module"))
        for c in m.get("checks", []):
            add(c.get("attack", ""), m.get("module", "module"))

    techniques = [{"techniqueID": tid, "score": n, "color": "",
                   "comment": ", ".join(sorted(comments.get(tid, [])))}
                  for tid, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    hi = max((n for n in counts.values()), default=1)
    return {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
        "domain": "enterprise-attack",
        "description": "Techniques staged by the pentest engine (analysis/staging only).",
        "sorting": 3,
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": hi},
        "techniques": techniques,
        "hideDisabled": True,
    }


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
def build_markdown(report, modules, paths, scan=None):
    t = report["totals"]
    sc = report["severity_counts"]
    L = []
    L.append("# Pentest Engine — Engagement Report\n")
    L.append(f"_Generated {report.get('generated', '')}_  ")
    if scan:
        L.append(f"\n**Source:** {'evidence folder' if scan.get('from_dir') else ('offline XML' if scan.get('from_xml') else 'live scan')}"
                 f" · **Mode:** {scan.get('mode', '-')}  ")
    L.append("\n> Analysis & staging only — attack paths are executed manually by an "
             "authorized operator. No exploits were launched.\n")

    L.append("## Summary\n")
    L.append(f"- Hosts: **{t['hosts']}** · Open ports: **{t['open_ports']}** · "
             f"Findings: **{t['findings']}** · CVEs: **{len(report['unique_cves'])}**")
    L.append("- Severity: " + " · ".join(f"{s}={sc.get(s, 0)}" for s in SEV_ORDER) + "\n")

    L.append("## Hosts\n")
    L.append("| Host | IP | OS | Grade | Ports | Findings |")
    L.append("|---|---|---|---|---|---|")
    for h in report["host_summary"]:
        L.append(f"| {h['host']} | {h['ip'] or ''} | {h['os'] or ''} | "
                 f"**{h['grade']}** | {h['open_ports']} | {h['findings']} |")

    L.append("\n## Findings\n")
    L.append("| Target | Sev | Category | Issue | CVEs |")
    L.append("|---|---|---|---|---|")
    for f in report["findings"]:
        tgt = f"{f['host']}:{f['port']}" if f.get("port") else f["host"]
        L.append(f"| {tgt} | {f['severity'].upper()} | {f['category']} | "
                 f"{f['title']} | {' '.join(f['cve'][:6])} |")

    L.append("\n## Per-service methodology (what to test next)\n")
    for m in modules:
        L.append(f"### {m['title']} — {m['target']}  ({m['severity'].upper()})")
        if m.get("summary"):
            L.append(f"{m['summary']}\n")
        for s in m.get("attack_surface", []):
            L.append(f"- ⚠ {s}")
        for c in m.get("checks", []):
            ref = " ".join(x for x in (c.get("owasp", ""), c.get("cwe", "")) if x)
            ref = f" _({ref})_" if ref else ""
            L.append(f"- `{c['attack']}`{ref} **{c['name']}** — {c['purpose']}\n  ```\n  {c['command']}\n  ```")
        L.append("")

    L.append("## Staged attack paths (operator queue)\n")
    if not paths:
        L.append("_No attack paths derived._")
    for p in paths:
        L.append(f"### {p['id']} — {p['name']}  ({p['severity'].upper()}, conf={p['confidence']}, score={p['score']})")
        L.append(f"_{p['rationale']}_\n")
        for s in p["steps"]:
            L.append(f"{s['order']}. **{s['tactic']}** `{s['technique_id']}` {s['technique']} @ {s['host']}  \n"
                     f"   → {s['guidance']}")
        L.append("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
_CSS = """
body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:28px;background:#0d1017;color:#d7dde6}
h1,h2,h3{color:#fff} h3{margin-top:18px}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13.5px}
th,td{border:1px solid #262d3a;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#1b212c} tr:nth-child(even){background:#141922}
code,pre{background:#11161f;border:1px solid #222b38;border-radius:6px}
pre{padding:8px 10px;overflow:auto} code{padding:1px 5px}
.sev{padding:1px 7px;border-radius:8px;color:#0d1017;font-weight:700;font-size:11.5px}
.banner{background:#1b212c;border:1px solid #2a3140;border-radius:8px;padding:8px 12px;color:#9aa4b2}
.warn{color:#ff8a3d}
"""
_SEVHEX = {"critical": "#e5484d", "high": "#f76808", "medium": "#ffb224", "low": "#8b95a5", "info": "#4c8dff"}


def _h(x):
    return html.escape(str(x or ""))


def build_html(report, modules, paths, scan=None):
    t = report["totals"]
    sc = report["severity_counts"]

    def sev_badge(s):
        return f"<span class=sev style='background:{_SEVHEX.get(s, '#888')}'>{s.upper()}</span>"

    def _exploit_cell(f):
        refs = f.get("exploit_refs") or []
        if not refs:
            return ""
        bits = []
        for r in refs[:3]:
            src = _h(r.get("source", ""))
            name = _h(r.get("name", "")[:40])
            url = _h(r.get("url", ""))
            bits.append(f'<a href="{url}" title="{name}" '
                        f'style="font-size:10px;padding:1px 5px;border-radius:3px;'
                        f'background:#eac23a22;color:#eac23a;text-decoration:none;'
                        f'margin-right:4px">{src}</a>')
        return "".join(bits)

    rows = "".join(
        f"<tr><td>{_h(f['host'])}{(':' + str(f['port'])) if f['port'] else ''}</td>"
        f"<td>{sev_badge(f['severity'])}"
        + (f"<br><code style='font-size:10px;color:#8b95a5'>{_h(f.get('cvss4', ''))}</code>"
           if f.get('cvss4') else "")
        + f"</td><td>{_h(f['category'])}</td>"
        f"<td>{_h(f['title'])}"
        + (f"<div style='margin-top:2px'>{_exploit_cell(f)}</div>"
           if f.get("exploit_refs") else "")
        + f"</td><td>{' '.join(_h(c) for c in f['cve'][:6])}</td></tr>"
        for f in report["findings"])
    hosts = "".join(
        f"<tr><td>{_h(h['host'])}</td><td>{_h(h['ip'])}</td><td>{_h(h['os'])}</td>"
        f"<td><b>{_h(h['grade'])}</b></td><td>{h['open_ports']}</td><td>{h['findings']}</td></tr>"
        for h in report["host_summary"])
    mods = []
    for m in modules:
        mods.append(f"<h3>{_h(m['title'])} — {_h(m['target'])} {sev_badge(m['severity'])}</h3>")
        if m.get("summary"):
            mods.append(f"<p>{_h(m['summary'])}</p>")
        for s in m.get("attack_surface", []):
            mods.append(f"<p class=warn>⚠ {_h(s)}</p>")
        mods.append("<table><tr><th>ATT&CK</th><th>Refs</th><th>Check</th><th>Command</th></tr>" + "".join(
            f"<tr><td>{_h(c['attack'])}</td>"
            f"<td>{_h(' '.join(x for x in (c.get('owasp', ''), c.get('cwe', '')) if x))}</td>"
            f"<td>{_h(c['name'])}</td>"
            f"<td><code>{_h(c['command'])}</code></td></tr>" for c in m.get("checks", [])) + "</table>")
    paths_html = []
    for p in paths:
        paths_html.append(f"<h3>{_h(p['id'])} — {_h(p['name'])} {sev_badge(p['severity'])} "
                          f"<small>conf={_h(p['confidence'])} score={p['score']}</small></h3>"
                          f"<p><i>{_h(p['rationale'])}</i></p><ol>")
        for s in p["steps"]:
            paths_html.append(f"<li><b>{_h(s['tactic'])}</b> <code>{_h(s['technique_id'])}</code> "
                              f"{_h(s['technique'])} @ {_h(s['host'])}<br>→ {_h(s['guidance'])}</li>")
        paths_html.append("</ol>")
    src = ("evidence folder" if scan and scan.get("from_dir") else
           "offline XML" if scan and scan.get("from_xml") else "live scan") if scan else "scan"
    # Optional engagement timeline — embedded as an inline SVG stripe if a
    # ledger DB is passed via scan['ledger'] (or scan['ledger_db']).
    timeline_html = ""
    ledger_db = (scan or {}).get("ledger") or (scan or {}).get("ledger_db")
    if ledger_db:
        try:
            from timeline import load as _tl_load, to_svg as _tl_svg
            tl = _tl_load(ledger_db)
            if tl.get("runs") or tl.get("findings"):
                timeline_html = ("<h2>Engagement timeline</h2>"
                                 "<div style='overflow-x:auto'>"
                                 + _tl_svg(tl, width=1000, height=96)
                                 + "</div>")
        except Exception:
            pass

    return f"""<!doctype html><html><head><meta charset=utf-8><title>Mimir — Engagement Report</title>
<style>{_CSS}</style></head><body>
<h1>Mimir — Engagement Report</h1>
<p class=banner>{_h(report.get('generated', ''))} · source: {_h(src)} · mode: {_h(scan.get('mode', '-') if scan else '-')}
&middot; Analysis &amp; staging only — no exploits were launched.</p>
<h2>Summary</h2>
<p>Hosts <b>{t['hosts']}</b> · Open ports <b>{t['open_ports']}</b> · Findings <b>{t['findings']}</b>
· CVEs <b>{len(report['unique_cves'])}</b> · {' '.join(f"{s}={sc.get(s, 0)}" for s in SEV_ORDER)}</p>
{timeline_html}
<h2>Hosts</h2><table><tr><th>Host</th><th>IP</th><th>OS</th><th>Grade</th><th>Ports</th><th>Findings</th></tr>{hosts}</table>
<h2>Findings ({len(report['findings'])})</h2>
<table><tr><th>Target</th><th>Sev · CVSS 4.0</th><th>Category</th><th>Issue · exploit refs</th><th>CVEs</th></tr>{rows}</table>
<h2>Per-service methodology</h2>{''.join(mods)}
<h2>Staged attack paths</h2>{''.join(paths_html) or '<p>No attack paths derived.</p>'}
</body></html>"""


# --------------------------------------------------------------------------- #
def write_pdf(report, modules, paths, path, scan=None):
    """PDF export via WeasyPrint when available; falls back to the HTML on disk
    with a clear note. The report content is unchanged — PDF is a view."""
    try:
        from weasyprint import HTML
    except Exception as exc:
        html_path = path.rsplit(".pdf", 1)[0] + ".html"
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(build_html(report, modules, paths, scan))
        return {"ok": False, "format": "html",
                "path": html_path,
                "reason": f"WeasyPrint not available ({exc}); wrote HTML instead"}
    body = build_html(report, modules, paths, scan)
    HTML(string=body).write_pdf(path)
    return {"ok": True, "format": "pdf", "path": path, "reason": ""}


# --------------------------------------------------------------------------- #
def build_runbook(report, modules, paths, scan=None):
    """Operator runbook: a checkbox playbook of the staged ATT&CK paths plus the
    per-target reference commands. The OPERATOR runs each item manually with their
    own tooling — the engine executes nothing here."""
    L = []
    L.append("# Operator Runbook\n")
    L.append(f"_Generated {report.get('generated', '')}_  ")
    if scan:
        L.append(f"_Mode: {scan.get('mode', '-')}  ·  Target: {scan.get('target', '-')}_  ")
    L.append("\n> Execute each step **manually**, inside your authorized, scope-confirmed "
             "engagement, with your own tooling. The engine does **not** run any of these — "
             "it stages them. Tick items as you complete them.\n")

    L.append("## 1. Staged attack paths (priority order)\n")
    if not paths:
        L.append("_No attack paths derived._\n")
    for p in paths:
        L.append(f"### {p['id']} — {p['name']}  ({p['severity'].upper()}, conf={p['confidence']}, score={p['score']})")
        L.append(f"_{p['rationale']}_\n")
        for s in p["steps"]:
            L.append(f"- [ ] **{s['order']}. {s['tactic']}** · `{s['technique_id']}` {s['technique']} "
                     f"@ **{s['host']}**  \n      {s['guidance']}")
            ab = s.get("abuse")
            if ab:
                L.append(f"      - _Abuse:_ {ab.get('impact', '')}")
                L.append(f"      - _How:_ `{ab.get('how', '')}`")
                L.append(f"      - _Opsec:_ {ab.get('opsec', '')}")
        L.append("")

    L.append("## 2. Per-target methodology — commands to run yourself\n")
    by_target = {}
    for m in modules:
        by_target.setdefault(m["target"], []).append(m)
    for target, mods in by_target.items():
        L.append(f"### {target}")
        for m in mods:
            for note in m.get("attack_surface", []):
                L.append(f"> ⚠ {note}")
            for c in m.get("checks", []):
                ref = " ".join(x for x in (c.get("owasp", ""), c.get("cwe", "")) if x)
                ref = f" _({ref})_" if ref else ""
                L.append(f"- [ ] `{c['attack']}`{ref} **{c['name']}** — {c['purpose']}\n"
                         f"      ```\n      {c['command']}\n      ```")
        L.append("")
    return "\n".join(L) + "\n"


def write_runbook(report, modules, paths, path, scan=None):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_runbook(report, modules, paths, scan))


def write_report(report, modules, paths, path, scan=None,
                 fact_db=None, engagement_id=None):
    """Write the engagement report. Phase 32: when `fact_db` + `engagement_id`
    are provided, append the Fact-ledger causal narrative so the report tells
    the story "step X ran command Y, parsed Z, which produced finding N"
    instead of only listing findings."""
    low = path.lower()
    if low.endswith((".html", ".htm")):
        data = build_html(report, modules, paths, scan)
        story = build_fact_story_html(fact_db, engagement_id)
        if story:
            data = data.replace("</body>", story + "\n</body>")
    else:
        data = build_markdown(report, modules, paths, scan)
        story = build_fact_story_markdown(fact_db, engagement_id)
        if story:
            data = data.rstrip() + "\n\n" + story
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)


# --------------------------------------------------------------------------- #
# Phase 34 — negative-results gate labels (Decepticon pattern). Maps the
# skip-verdict kinds autopilot.py emits to human-readable gate names for
# the "tested surface vs deferred coverage" report section.
# --------------------------------------------------------------------------- #
_GATE_LABELS = {
    "skipped_institutional":       "Institutional-TLD block",
    "skipped_scope":               "ROE scope",
    "skipped_window":              "Allowed-window",
    "skipped_forbidden_technique": "Forbidden-technique list",
    "skipped_noise":               "Noise ceiling",
    "skipped_risk":                "Risk-tag filter",
    "skipped_command":             "Command-safety deny-list",
    "skipped_argv_not_allowed":    "Argv allow-list",
    "skipped_scope_drift":         "Dial-time DNS scope re-check",
    "skipped_budget":              "Budget cap (tokens/turns)",
    "skipped_user_declined":       "Operator declined (--confirm)",
    "skipped_resume":              "Prior-run resume",
    "skipped_max_steps":           "Max-steps cap",
}


def _gate_label(kind):
    """Pretty label for a `skipped_*` verdict kind."""
    if kind in _GATE_LABELS:
        return _GATE_LABELS[kind]
    bare = kind[len("skipped_"):] if kind.startswith("skipped_") else kind
    return bare.replace("_", " ").capitalize()


def _build_negative_results_markdown(story):
    """Phase 34 — render the Decepticon "tested surface vs deferred
    coverage" section. Groups skipped Facts by gate, cites approved plan
    hashes, and shows the fraction of staged steps that actually ran.
    Returns a Markdown string (may be empty when there's nothing to say)."""
    if not story:
        return ""
    skips = story.get("skips") or []
    executed_facts = [f for f in (story.get("steps") or [])
                      if (f.get("data") or {}).get("verdict")
                      in ("executed_ok", "executed_nonzero", "timeout")]

    # Nothing of substance to show when both are empty.
    if not skips and not executed_facts:
        return ""

    total_considered = len(skips) + len(executed_facts)
    out = ["### Tested surface vs deferred coverage", ""]

    # Plan-hash attribution (Phase 34 #2 pairing). Lists unique approved
    # hashes so the report ties the deferral totals to the exact plan.
    approved_hashes = sorted({
        (f.get("data") or {}).get("plan_hash_approved")
        for f in executed_facts
        if (f.get("data") or {}).get("plan_hash_approved")})
    plan_hashes = sorted({
        (f.get("data") or {}).get("plan_hash")
        for f in executed_facts
        if (f.get("data") or {}).get("plan_hash")})
    if approved_hashes:
        out.append("*Approved plan hash(es):* "
                   + ", ".join(f"`{h[:16]}…`" for h in approved_hashes))
        out.append("")
    elif plan_hashes:
        out.append("*Computed plan hash(es):* "
                   + ", ".join(f"`{h[:16]}…`" for h in plan_hashes)
                   + "  _(no `--approve-plan-hash` was supplied)_")
        out.append("")

    # Headline numbers.
    if total_considered:
        pct = round(100 * len(executed_facts) / total_considered, 1)
        out.append(f"**{len(executed_facts)}** of **{total_considered}** "
                   f"staged steps actually ran (**{pct}%**); "
                   f"**{len(skips)}** were deferred by the safety chain, "
                   f"operator, or budget caps.")
        out.append("")

    if not skips:
        out.append("_No skipped steps — every staged step ran._")
        out.append("")
        return "\n".join(out)

    # Group by kind, most-common first.
    by_kind = {}
    for f in skips:
        by_kind.setdefault(f.get("kind", "unknown"), []).append(f)

    for kind in sorted(by_kind.keys(), key=lambda k: (-len(by_kind[k]), k)):
        bucket = by_kind[kind]
        out.append(f"**{_gate_label(kind)}** — {len(bucket)} deferred")
        for f in bucket[:20]:
            d = f.get("data") or {}
            name = d.get("name", "?")
            host = d.get("host", "?")
            reason = d.get("reason", "")
            cmd = (d.get("command") or "")[:80]
            line = (f"  * **#{f['id']}** `{name}` on `{host}`"
                    + (f" — {reason}" if reason else ""))
            out.append(line)
            if cmd:
                out.append(f"    _would have run:_ `{cmd}`")
        if len(bucket) > 20:
            out.append(f"  * _… and {len(bucket) - 20} more_")
        out.append("")

    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Phase 32 — Fact-ledger causal narrative. Walks the append-only Facts for an
# engagement and renders step -> parsed_result -> finding chains, plus hints
# and sidequestions. Safe no-op when fact_db or engagement_id is unset.
# --------------------------------------------------------------------------- #
def _collect_fact_story(fact_db, engagement_id):
    if not (fact_db and engagement_id):
        return None
    try:
        import os
        if not os.path.exists(fact_db):
            return None
        import fact_ledger
        facts = list(fact_ledger.replay(fact_db, engagement_id))
    except Exception:
        return None
    if not facts:
        return None
    # Index by id for fast citation lookup.
    by_id = {f["id"]: f for f in facts}
    steps        = [f for f in facts if f["kind"] in
                    ("executed_ok", "executed_nonzero", "timeout")]
    parsed_facts = [f for f in facts if f["kind"] == "parsed_result"]
    hints        = [f for f in facts if f["kind"] == "hint"]
    skips        = [f for f in facts if f["kind"].startswith("skipped_")]
    reopens      = [f for f in facts if f["kind"] == "reopen"]
    questions    = [f for f in facts if f["kind"].startswith("sidequestion:")]
    return {
        "all": facts, "by_id": by_id, "steps": steps,
        "parsed_facts": parsed_facts, "hints": hints, "skips": skips,
        "reopens": reopens, "questions": questions,
        "total": len(facts), "engagement_id": engagement_id,
    }


def build_fact_story_markdown(fact_db, engagement_id):
    """Render the causal narrative as Markdown. Empty string when no Facts."""
    story = _collect_fact_story(fact_db, engagement_id)
    if not story:
        return ""
    out = ["## Autopilot causal narrative",
           "",
           f"Engagement `{engagement_id}` has **{story['total']}** Facts "
           f"in the append-only ledger (see `fact_ledger.py`). Each line "
           f"is one immutable event; `from` cites prior Facts that caused "
           f"this one.",
           ""]
    if story["steps"]:
        out += ["### Steps executed", ""]
        for f in story["steps"]:
            d = f["data"] or {}
            out.append(
                f"* **#{f['id']}** [{f['ts'][:19]}] `{d.get('verdict', '?'):<18}` "
                f"{d.get('name', '?')}  "
                f"(host `{d.get('host', '?')}`, "
                f"approved_by={d.get('approved_by', '?')}, "
                f"io_nonce `{d.get('io_nonce', '?')[:8]}…`)  "
                f"→ `{(d.get('command') or '')[:100]}`")
        out.append("")
    if story["parsed_facts"]:
        out += ["### Parsed-result Facts (observe step)", ""]
        for f in story["parsed_facts"]:
            d = f["data"] or {}
            counts = d.get("counts") or {}
            parent = (f["from_fact_ids"] or [None])[0]
            out.append(
                f"* **#{f['id']}** cites **#{parent}** — "
                f"{d.get('source_tool', '?')} parse: "
                f"{counts.get('hosts', 0)} hosts, "
                f"{counts.get('services', 0)} services, "
                f"{counts.get('findings', 0)} findings, "
                f"{counts.get('urls', 0)} URLs, "
                f"{counts.get('hints', 0)} hints.")
        out.append("")
    if story["hints"]:
        out += ["### Tactical hints emitted", ""]
        for f in story["hints"]:
            parent = (f["from_fact_ids"] or [None])[0]
            hint = (f["data"] or {}).get("hint", "")
            out.append(f"* **#{f['id']}** (from parse Fact #{parent}) — {hint}")
        out.append("")
    # Phase 34 — negative-results section (Decepticon pattern). Groups
    # skipped Facts by gate, cites any approved plan hash, and surfaces
    # the "tested surface vs deferred coverage" fraction — so the report
    # answers "what WOULD have run but didn't?" alongside "what did run?".
    out.append(_build_negative_results_markdown(story))
    if story["reopens"]:
        out += ["### Corrective facts (reopen)", ""]
        for f in story["reopens"]:
            d = f["data"] or {}
            out.append(
                f"* **#{f['id']}** corrects **#{d.get('corrects_id', '?')}** "
                f"(was `{d.get('corrects_kind', '?')}`): {d.get('reason', '')}")
        out.append("")
    if story["questions"]:
        out += ["### Operator sidequestions", ""]
        for f in story["questions"]:
            d = f["data"] or {}
            if f["kind"] == "sidequestion:pending":
                out.append(f"* **#{f['id']}** PENDING — {d.get('question', '')!r}")
            else:
                parent = (f["from_fact_ids"] or [None])[0]
                out.append(f"* **#{f['id']}** answers **#{parent}** — {d.get('answer', '')!r}")
        out.append("")
    return "\n".join(out)


def build_fact_story_html(fact_db, engagement_id):
    """Minimal HTML wrapper around the Markdown story (so the HTML report
    keeps a consistent voice without a Markdown->HTML dep)."""
    md = build_fact_story_markdown(fact_db, engagement_id)
    if not md:
        return ""
    # Cheap MD-ish-to-HTML: wrap in <pre> inside a section. Operators who
    # want polished HTML can run the MD through pandoc separately.
    body = _h(md)
    return (f'<section id="autopilot-fact-story">'
            f'<h2>Autopilot causal narrative</h2>'
            f'<pre class="fact-story">{body}</pre></section>')


def write_navigator(modules, paths, path, name="Pentest Engine — staged techniques"):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(navigator_layer(modules, paths, name), fh, indent=2)
