# CLAUDE.md
Project context for Claude Code. Read this first.

## What this is
A **knowledge-driven pentest orchestration engine** for **authorized / lab / CTF
use only**. It ingests nmap output (or a whole engagement evidence folder), builds
an inventory + findings, runs per-service assessment modules, correlates findings
into MITRE ATT&CK-mapped attack paths, and **stages** them for a human operator —
with a PySide6 (Qt6) console / dashboard for review and tracking.

## Hard rules (see docs/instructions.md — the constitution)
- **Authorized use only.** Targets must be in a written engagement scope.
- **Methodology, not weaponization.** Modules emit enumeration / authorized
  credential-testing steps mapped to ATT&CK. Do **not** add exploit payloads,
  exploit runners, C2, or auto-exploitation. Attack paths are *staged* for a
  human operator who runs each step manually with their own tooling; staging
  gates on scope confirmation.
- **Knowledge-driven.** Methodology, routing and mappings live in `docs/` as
  Markdown (fenced ```yaml blocks). The Python is a generic engine that loads
  them. Prefer a doc edit over a code change.
- **ATT&CK is the shared vocabulary.** Every check / path step carries a
  technique id; AppSec checks (web/API/...) additionally carry an OWASP
  (WSTG / API Top 10 / MASVS) reference and a CWE id.

## Layout
```
ciphers.py, ciphers_v4.py     TLS cipher engine + nmap SSL/TLS analyzer (Tkinter)
nmap_analyzer.py              full-spectrum nmap analyzer (Inventory) — Tkinter GUI + --no-gui
attack_path_engine.py         findings -> ATT&CK attack paths (Correlation; staging only)
assess.py                     end-to-end CLI pipeline (scope gate -> scan -> analyse -> stage)
profiles.py                   VAPT / Red Team scan profiles (enumeration depth only)
evidence.py                   ingest an engagement evidence folder -> merged inventory
reporting.py                  engagement report (MD/HTML) + ATT&CK Navigator layer. Phase 32: build_fact_story_markdown/_html render the Fact-ledger causal narrative (step → parsed_result → finding chains, hints, sidequestions, reopens) when --fact-db is provided. Phase 34: the causal narrative now includes a "Tested surface vs deferred coverage" section — skipped Facts grouped by gate, executed/total fraction, and the approved plan hash cited — so the report answers "what did autopilot NOT do and why?" as clearly as "what did it do?".
ledger.py                     persistent SQLite engagement ledger (+ run diff, triage)
enrich.py                     live CISA-KEV + FIRST-EPSS feeds (cached, offline-safe) for risk
exploit_refs.py               CVE -> public exploit REFERENCES (links, never payloads); bundled seed + ExploitDB cache
cvss4.py                      CVSS 4.0 vector + band per finding (deterministic, offline-safe)
roe.py                        Rules of Engagement hard-gates — machine-checked filter of the staged queue (mimir-roe)
autopilot.py                  Autopilot v1 — opt-in one-pass executor of the staged plan; 9-stage gate chain (institutional / scope / window / forbidden-tech / noise / risk / command-safety-deny + Phase 28: argv-allow-list + dial-time-scope); approver attribution per verdict; budget caps (tokens/turns); Fact-ledger audited (mimir-autopilot). Phase 34: SAFETY_CRITICAL_SLOTS contract (`_GATE_CHAIN_CONTRACT`) fires `GateChainIncompleteError` at import/run if any gate is missing (override: `MIMIR_ALLOW_UNSAFE_GATES=1`). `--emit-plan FILE` writes `{plan_hash, steps}` for operator review (no `--yes-i-am-authorized` needed); `--approve-plan-hash HASH` requires the computed SHA256 over `(command, host, technique_id)` to match before running (mismatch → exit 2). Every verdict carries `plan_hash` + `plan_hash_approved` so the audit trail is tamper-evident.
scope_guard.py                Phase 28: dial-time DNS re-check (ARTEX ADR-002). Before subprocess spawn, resolve every hostname in the command and refuse if any resolved IP falls outside ROE in_scope CIDRs. Defeats DNS rebinding + short-TTL drift.
fact_ledger.py                Phase 28+30: append-only Fact graph (Cairn pattern). Immutable Facts, hyperedge intents via from_fact_ids, reopen = corrective Fact citing original. Phase 30 adds sidequestion:pending/answered + kind=hint Facts; CLI gains `ask` / `answer` / `hints`. SQLite-backed per-engagement (mimir-facts).
autopilot_loop.py             Autopilot v2 — observe-decide-run loop. Phase 29: links each parser hit to its step Fact (source_fact_id on findings/services/urls), rerank dedup by situation key (hosts/findings/paths/urls/subs/hints counts). Phase 30: hints written as Facts; halts on pending sidequestions (mimir-autopilot-loop)
parsers/                      tool-output parsers for Autopilot v2's observe step:
                                nmap (text + grepable + XML), nuclei (JSONL),
                                httpx (JSONL, Phase 26), subfinder/assetfinder/amass (text, Phase 26),
                                feroxbuster/gobuster/dirsearch/ffuf (text + JSON, Phase 26),
                                generic regex fallback. Add a parser by appending (("prefix",), fn) to _ROUTES.
slm/                          Mimir SLM training stack:
                                trace.py      — opt-in SQLite sink (MIMIR_SLM_TRACE_DB=) for every qualia.decide/qualia.prose call; vault.redact-scrubbed
                                reward.py     — scalar reward [-1..1] per trace from lessons + autopilot verdicts + curator + optional peer
                                distill.py    — teacher-student dataset builder (big local model teaches the small SLM)
                                rl.py         — GRPO group-sampling + z-score advantage normalisation + online trainer recipe
                                bridge.py     — mutual-teacher bridge with Crucible SLM (export/import corpora + query_peer over HMAC)
                                seed.py       — bootstrap corpus from docs/ + fixtures + evals so readiness is non-zero from day 1
                                train_dpo.py  — ACTUAL DPO trainer (offline-friendly, QLoRA-shaped, --dry-run validates without a GPU)
                                promote.py    — persistent LLM role pins (Phase 27); llm.pick reads ~/.mimir/llm-pins.json. Phase 34: pin history (last 20 snapshots) + `rollback_last()` reversible undo; CLI `mimir-slm promote --show-history` / `--rollback-last`; legacy flat schema migrates transparently on write
                                planner.py    — Phase 33: v3 LLM next-step proposer. Routes via qualia.decide; deterministic fallback from hints + unverified findings; proposed steps land on AUTOPILOT-V3-SYNTH under the same gate chain. Opt-in via `--llm-planner`.
mimir_slm.py                  operator CLI (mimir-slm): status / trace / curate / export / reward / distill / rl / peer-sync / seed / train (DPO)
tools/crucible_peer_mock.py   dev-only mock of Crucible's /slm/peer-opinion endpoint — lets slm.bridge.query_peer round-trip before the real endpoint deploys
timeline.py                   engagement timeline from the ledger (Markdown + SVG stripe) (mimir-timeline)
vault.py                      AES-256-GCM encrypted engagement credential vault (mimir-vault) — never auto-fills into staged commands
opsec.py                      per-step noise score + profile ceiling (stealth/normal/aggressive) (mimir-opsec)
ct_monitor.py                 Certificate Transparency lookup (crt.sh; cached + offline-safe) (mimir-ct)
roe_parse.py                  LLM-parse PDF/TXT/MD engagement doc -> structured ROE YAML (mimir-roe-parse)
sdk/                          plugin SDK: BaseModule / ModuleParams / TestHarness; `mimir.modules` entry-point group
apptargets.py                 AppSec: web-app targets (auto-promote http/https + operator --web)
pentest_console.py            PySide6 console: Attack Paths + Modules tabs + staging queue
attack_dashboard.py / mimir.py   target-acquisition dashboard + single GUI entry (.exe)
webapi.py                     read-only REST API + web GUI over the --emit-json contract (mimir-web)
ad_graph.py                   ingest BloodHound/SoapHound/RustHound -> AD graph -> staged paths (mimir-adgraph)
copilot.py                    engagement co-pilot: LLM-first ranking + score trace + lessons bias (mimir-copilot)
lessons.py                    what-worked ledger — bounded copilot bias from past operator outcomes (mimir-lessons)
llm.py                        optional LOCAL LLM layer (Ollama); offline-safe, cloud models excluded
qualia.py                     LLM-first qualitative decisions with deterministic fallback (every judgment call routes here)
advisor.py                    local-LLM co-pilot: Planner/Narrator/Adviser — full tradecraft (mimir-advisor)
mcp_server.py                 read-only MCP server over an engagement (mimir-mcp); query-only
knowledge_loader.py           parses docs/ yaml knowledge blocks
validate_kb.py                knowledge-base integrity check (CI)
modules/                      generic doc-backed dispatcher + per-service fallbacks
                              (+ target-driven AppSec: web_app / api / mobile / thick
                              [win/linux/macos] / cloud / wireless / kubernetes / source
                              / identity / hypervisor / web_recon [subdomain enum +
                              takeover, hidden vhost, CDN origin, GraphQL, cache
                              poisoning] / ai_target [OWASP LLM Top 10] — OWASP WSTG/
                              API-Top-10/MASVS/LLM-Top-10 + CWE + ATT&CK-Cloud/
                              Containers/ICS; 3rd-party plugins via `mimir.modules`)
docs/                         the knowledge base (constitution, registry, maps, module methodology)
tests/                        run_tests.py + fixtures (full_scan.xml, scan.xml, scan.nmap)
evals/                        eval harness: scenario YAMLs + bench.py (mimir-bench) — measured coverage, A/B deterministic vs LLM
```

## Run / verify
```
pip install -r requirements.txt
python run_tests.py ; python validate_kb.py
python nmap_analyzer.py tests/fixtures/full_scan.xml --no-gui --json /tmp/r.json
python -m modules tests/fixtures/full_scan.xml          # knowledge-driven methodology
python assess.py --from-xml tests/fixtures/full_scan.xml --yes
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --web http://target/app --api http://target/api  # AppSec: OWASP WSTG + API Top 10
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --mobile app.apk --thick client.exe  # AppSec: MASVS mobile + thick-client review
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --cloud aws --cloud azure  # AppSec: ATT&CK-Cloud posture (aws/azure/gcp)
python attack_path_engine.py tests/fixtures/full_scan.xml
python knowledge_loader.py                              # KB summary; run after editing docs/
# GUIs (need a display; headless: --selftest)
python mimir.py tests/fixtures/full_scan.xml
# Packaging (cross-platform): pip/pipx OR a per-OS native binary
pip install .[gui]                                     # mimir / mimir-cli / mimir-scan
python build_app.py                                    # Mimir.exe | Mimir | Mimir.app
# Engagement JSON contract (feeds the read-only flutter/ desktop viewer)
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --emit-json eng.json
python webapi.py eng.json                              # read-only REST API + web GUI (mimir-web)
# AD attack-path graph (operator collects with BloodHound/SoapHound/RustHound; engine ingests + stages)
python ad_graph.py bloodhound.zip --owned "DOMAIN USERS@DOMAIN"          # staged priv-esc paths to DA
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --bloodhound bloodhound.zip  # merge AD paths
python copilot.py eng.json --why                       # co-pilot: ranked next-best actions + score breakdown
# LOCAL LLM co-pilot (Ollama) — optional, offline-safe, concrete red-team tradecraft (authorized use)
python llm.py --selftest                               # show reachable models + role picks (planner/narrator/adviser/embed)
python advisor.py eng.json --summary --advise          # exec summary (narrator) + next-moves (adviser)
python advisor.py eng.json --runbook rb.md             # operator runbook + AI-expanded playbook (Planner)
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --llm --emit-json eng.json --runbook rb.md
python mcp_server.py eng.json --selftest               # read-only MCP surface (mimir-mcp); wire into an LLM client
#   NOTE: Ollama data stays local; cloud (':cloud') models are excluded unless MIMIR_LLM_ALLOW_CLOUD=1.
#   If :11434 fails to bind on Windows (excluded-port-range), run `OLLAMA_HOST=127.0.0.1:21434 ollama serve`
#   and point the engine at it: set OLLAMA_HOST=http://127.0.0.1:21434
# Live risk enrichment + per-asset scoring + engagement ledger (run diff + triage)
python enrich.py                                       # cache/summarise CISA-KEV + FIRST-EPSS
python assess.py --from-xml tests/fixtures/full_scan.xml --yes --enrich --ledger eng.db
python ledger.py eng.db                                # history + diff (new/fixed/muted)
python ledger.py eng.db triage <key> --status false_positive   # disposition a finding
# Lessons — what-worked ledger; feeds bounded bias into copilot ranking
python lessons.py eng.db record --technique T1210 --context smb --outcome worked
python copilot.py eng.json --top 10 --why --lessons eng.db     # apply the bias
# Governance + reporting extras
python roe.py eng.json engagement.roe.yml --json filtered.json  # apply ROE hard-gates + audit trail
python timeline.py eng.db --svg tl.svg                # engagement timeline (Markdown to stdout + SVG stripe)
python cvss4.py --severity critical --category "CVE (vulners)" --exploit  # inspect a CVSS 4.0 vector
# Eval harness (CI-friendly measured coverage; optional A/B deterministic vs LLM)
python -m evals.bench                                  # run all scenarios, exit non-zero on any miss
python -m evals.bench --compare-llm --json out.json    # A/B against LLM-first (needs Ollama)
```

## Conventions
- CLI-first; every capability runs headless (`--no-gui` / `--selftest`).
- GUI is PySide6 (Qt6), cross-platform (Windows/Linux/macOS). Ship via pip/pipx
  (`pip install .[gui]` → `mimir`) or a native binary (`python build_app.py`).
- Windows + Python 3.11: force UTF-8 stdio; avoid 3.12-only f-string syntax.
- Keep built-in module fallbacks in sync so the engine runs if `docs/` is absent.
- Validate after editing docs (`python validate_kb.py`).

## Good next tasks
1. Per-check risk tags (safe|intrusive) so VAPT hides lockout-risky steps.
2. Surface live EPSS/KEV provenance in the report + a console triage UI (the risk
   model, live enrichment via `enrich.py`, and ledger run-diff/triage already land in Phase 1).
3. Operator runbook export from the staged queue (methodology checklist; operator runs it).
4. Phase-2 hardening: scope guard, shared finding schema, per-host concurrency (see docs/PHASE2.md).
