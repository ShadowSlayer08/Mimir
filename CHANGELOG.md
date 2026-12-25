# Changelog

All notable changes to Mimir land here. Older entries are condensed into
"phase" headings; the versions used by the Python package are documented in
`pyproject.toml`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project tracks [SemVer](https://semver.org/).

## [Unreleased]

### Added
- **Phase 34 — tamper-evident autonomous runs (4-pattern bundle).**
  Lifts four more complementary patterns from ARTEX, Cairn, Decepticon
  and Strix into one coherent capability: an autopilot run that can
  prove it did exactly what the operator approved, with a reversible
  pin history and a report that shows the deferrals as clearly as the
  executions.
  * **(#1) SAFETY_CRITICAL_SLOTS — gate chain contract** (Decepticon).
    New `autopilot._GATE_CHAIN_CONTRACT` names every required gate
    (institutional / scope / window / forbidden-technique / noise /
    risk / command-safety / argv-allow-list / dial-time-scope) and
    `_assert_gate_chain_intact()` fires on module load AND on the
    first step of every `run()`. A refactor that drops a gate — in
    the module or in the `gates` tuple — raises
    `GateChainIncompleteError` at import or at run time, naming what's
    missing. Only override: `MIMIR_ALLOW_UNSAFE_GATES=1` (documented
    opt-out). Guarantees future refactors can't accidentally thin the
    safety chain.
  * **(#2) Digest-bound approval** (Strix). New
    `autopilot.compute_plan_hash(steps)` = SHA256 over the canonical
    `(command, host, technique_id)` of each step in execution order.
    CLI: `mimir-autopilot ENG.json --emit-plan plan.json` writes
    `{plan_hash, step_count, steps}` for operator review without
    executing anything (no `--yes-i-am-authorized` required).
    `--approve-plan-hash HASH` requires the computed hash to match
    before any step runs; mismatch aborts with verdict
    `aborted_plan_hash_mismatch` and exit code 2. When the hash
    matches, every executed verdict and the summary carry
    `plan_hash_approved: <SHA256>` — the audit trail proves the run
    matches the approved plan. `plan_hash` (observational) is stamped
    on all executed + dry-run records regardless.
  * **(#3) Pin history + rollback-last** (ARTEX RSI). Pin file
    (`~/.mimir/llm-pins.json`) grows a nested schema `{current: {...},
    history: [{ts, pins}, ...]}` keeping the last 20 snapshots.
    Backward-compatible: the legacy flat schema still loads and is
    migrated transparently on first write. New
    `slm.promote.rollback_last()` restores the previous `current` and
    pops the snapshot. CLI: `mimir-slm promote --show-history` prints
    the history, `mimir-slm promote --rollback-last` reverts to the
    previous pins (exit 2 when no history exists). `promote` with an
    identical state is idempotent and does NOT grow history.
  * **(#4) Negative-results section in reports** (Decepticon).
    `reporting.build_fact_story_markdown` replaces the flat "Gate
    skips" list with a **Tested surface vs deferred coverage**
    section that groups skipped Facts by gate (Institutional-TLD
    block / ROE scope / Noise ceiling / Argv allow-list / Dial-time
    scope / Budget cap / Operator declined / …), shows the
    executed/total fraction (e.g. "**12** of **47** staged steps
    actually ran (**25.5%**)"), and cites the approved plan hash so
    the report pairs *what ran* with *what would have run*. The
    answer to "what did autopilot NOT do and why?" is now first-class.
  * 34 new unit tests in `tests/test_phase34.py` cover every
    surface: contract-violation detection + env override, plan-hash
    stability + mutation detection, run-level approve/mismatch flow,
    CLI exit codes, pin-history growth + cap + legacy migration, and
    negative-results rendering with and without skips.
- **Phase 32 + 33 bundled — report the story + v3 LLM planner.**
  * **(32) Fact-ledger causal narrative in reports.** New
    `reporting.build_fact_story_markdown` / `_html` walk the
    Fact ledger for an engagement and render the full step →
    parsed_result → finding chain, plus hints, gate skips,
    sidequestions, and reopens. `write_report(report, ...,
    fact_db=PATH, engagement_id=ID)` appends the story section
    to the generated MD / HTML report. The audit story is now
    client-readable: "step #7 ran `nmap 10.0.0.5` (nonce
    abcd1234…) → parsed_result #8 extracted 2 services + 1 hint
    → finding #12 (CVE-2024-XXXX, verified by matched-at quote)
    sourced from Fact #8".
  * **(33) v3 LLM planner** (`slm/planner.py`,
    `mimir-autopilot-loop --llm-planner`). After each v2 iteration's
    observe + merge + re-dispatch, the planner builds a compact state
    summary (hosts + ports + finding titles + unverified findings +
    hints + AppSec surface) and asks the planner LLM via
    `qualia.decide` for up to N concrete next-step commands. Proposals
    pass the same gate chain (institutional / ROE / noise / risk /
    command-safety / argv allow-list / dial-time scope) and land on a
    new `AUTOPILOT-V3-SYNTH` attack path. Deterministic fallback
    turns tactical hints + unverified findings into probe commands
    when Ollama is offline. One `kind=planner_proposal` Fact per
    accepted proposal records the LLM's rationale for audit.
  * Integration test (`tests/integration/test_full_stack.py`) drives
    the whole stack: `assess.py` fixture → `autopilot.run` with
    `--fact-db` → `reporting.build_fact_story_markdown` → verify the
    Fact ledger populated and the narrative renders with correct
    counts. Second integration test exercises
    `autopilot_loop.run_loop` → verifies `parsed_result` Facts cite
    step Facts and `source_fact_id` propagates to findings.
  * 12 new unit tests in `tests/test_phase32_33.py` + 2 integration
    tests. Dry-run step records now carry `io_nonce` for audit
    continuity (previously only execution-path verdicts did).
- **Phase 29 + 30 + 31 bundled — graphs link up, planner talks back,
  trust the inputs.** Three phases shipped together, continuing to
  borrow from ARTEX + Cairn.
  * **(29) Link exploration ↔ asset graph via source_fact_id.**
    `autopilot_loop._observe_results` now writes one `parsed_result`
    Fact per parser hit (citing the step's verdict Fact via
    `io_nonce` lookup), and every merged finding / service / URL
    carries `source_fact_id` pointing back to that Fact. Full causal
    chain: step -> parsed_result -> finding.
  * **(29) Cancel-cause attribution.** `summary["aborted_by"]` is set
    on every exit path: `human_sigint`, `budget_turns`,
    `budget_tokens` (new: budget exhaustion now marks aborted=True +
    reason). `None` on clean completion.
  * **(29) Re-rank dedup by situation key.** `_situation_key` is a
    tuple of (hosts, findings, paths, urls, subdomains, hints)
    counts. When unchanged between iterations, `_rerank` reuses the
    prior count instead of calling `copilot.recommend_from_engagement`.
    `iter_rec["rerank_skipped"]` records the fact. Measured saving:
    1 LLM call per converged iteration.
  * **(30) Hints as a first-class Fact kind** (from Cairn). Parsers
    gain a `hints: list[str]` field. `parsers.nmap` emits tactical
    hints for SMB (null-session), LDAP (anon-bind), MySQL/Postgres/
    MSSQL (default-cred check), RDP (NLA + CredSSP, avoid brute).
    `autopilot_loop._merge_hints` dedup-merges into
    `engagement["hints"]`; `_record_hint_facts` writes each as a
    `kind=hint` Fact citing the parent `parsed_result` Fact.
    Browse: `mimir-facts hints <engagement>`.
  * **(30) Sidequestion ask/answer** (from ARTEX `sidequestion`).
    Mid-run operator-in-the-loop questions. `mimir-facts ask
    <engagement> "<question>"` appends `kind=sidequestion:pending`;
    autopilot v2 halts at the top of the next iteration until the
    operator runs `mimir-facts answer <id> "<answer>"` which appends
    `kind=sidequestion:answered` citing the pending Fact.
    `out["halted_on"] = "sidequestion"` on the loop summary.
  * **(31) Nonce-tagged tool output** (from ARTEX
    `agent/untrusted_boundary.go`, ADR-001). Every subprocess spawn
    gets a fresh 128-bit hex nonce. `rec["io_nonce"]` lands on every
    verdict and every Fact. `autopilot.tag_stdout_for_llm(text,
    nonce)` wraps text with `<<MIMIR_TOOL_OUTPUT:nonce>>...END`
    markers; `autopilot.verify_llm_output_is_tool_output(text, nonce)`
    checks both markers are present. Defends the v3 LLM feedback
    loop against spoofed tool-output injection — the LLM can't know
    the nonce, so it can't fake tool output in its own responses.
  * 19 new tests in `tests/test_phase29_30_31.py`.
- **Phase 28 — autonomous-first constitution + six borrowed patterns.**
  Learned from ARTEX (go-based LLM-driven pentest platform) and Cairn
  (state-space search engine, 54/54 problems on a pentest hackathon).
  Constitution rule 2 reframed from "Methodology, not weaponization —
  staging only" to "Methodology-driven autonomous testing" with two
  first-class modes (staging + autonomous), and a new rule 8
  "Autonomous-mode hardening" that spells out the six borrowed layers:
  * **Argv allow-list gate** (from ARTEX). On top of the deny-list,
    `--allow-bin nmap --allow-bin curl ...` or
    `MIMIR_AUTOPILOT_ALLOWED_BINS=nmap,curl` requires every simple
    command in a pipeline to start with a listed binary. Shell wrappers
    (`sudo` / `env` / `xargs` / `find -exec`) never inherit the allow;
    each nested command must pass. `$()` / backticks / `<()` are refused
    outright. Verdict: `skipped_argv_not_allowed`.
  * **Dial-time scope re-check** (from ARTEX ADR-002) — new
    `scope_guard.py` resolves every hostname in the command AT subprocess
    spawn and refuses if any resolved IP falls outside the ROE's
    in-scope CIDRs. Defeats DNS rebinding + short-TTL drift. Verdict:
    `skipped_scope_drift`. No-op when ROE has no CIDR-shaped in_scope
    rules.
  * **Budget caps** (from ARTEX) — `--budget-tokens N` and
    `--budget-turns N` cap the cumulative spend across the run.
    Tokens are approximated as 100/second of wall time; turns are
    exact subprocess counts. Default: unbounded. Verdict:
    `skipped_budget`.
  * **Approver attribution** (from ARTEX) — every verdict record now
    carries `approved_by: rule | human | model | system`. `human` is
    `--confirm` yes; `rule` is gate chain pass; `system` is dry-run
    or auto-flow; `model` reserved for a future human-in-the-loop
    model gate.
  * **Fact ledger** (from Cairn) — new `fact_ledger.py` +
    `mimir-facts` CLI. Append-only SQLite Facts; every autopilot step
    verdict lands as one immutable Fact. Cairn-style hyperedge
    intents via `from_fact_ids`. `mimir-facts reopen <id> <reason>`
    appends a corrective Fact citing the original; `mimir-facts
    replay <engagement>` emits JSONL of every Fact in append order.
    `--fact-db FILE` wires autopilot to write there.
  * **Verified findings** (from ARTEX) — parsers tag `new_findings`
    with `verified: bool` + `evidence_quote: str`. Nuclei: verified
    when `matched-at` is present. Generic: verified with the
    surrounding 40-char snippet around the CVE match. Downstream
    consumers can deprioritize unverified findings.
- **Phase 27 — `mimir-slm promote` pin manager (the "ship it" moment).**
  `slm/promote.py` reads/writes `~/.mimir/llm-pins.json` (overridable via
  `MIMIR_LLM_PINS=`). `llm.pick(role)` now resolves in this order:
  env override (`MIMIR_LLM_MODEL` / `MIMIR_LLM_<ROLE>`) → **pin file** →
  preference table → first local model. Cloud guardrail still applies
  to the pin. CLI: `mimir-slm promote <tag>` defaults to `planner +
  adviser` roles; `--role {planner|adviser|narrator|embed|all}` targets
  one or all; `--show` prints the current map; `--rollback [--role R]`
  removes one or clears the whole file. Warns if the promoted tag isn't
  visible to `ollama list` right now.
- **Phase 26 — AppSec surface in Autopilot v2.**
  * `parsers.base.ParseResult` gains `new_urls` + `new_subdomains`.
  * New parsers: `parsers.httpx` (JSONL), `parsers.subfinder`
    (subdomain-per-line; routes `subfinder` / `assetfinder` / `amass`),
    `parsers.feroxbuster` (text + JSON; routes `feroxbuster` /
    `gobuster` / `dirsearch` / `ffuf`).
  * `autopilot_loop._observe_results` tracks new URLs + subdomains
    per iteration and merges them into `engagement["appsec_urls"]` and
    `["appsec_subdomains"]` (dedup'd).
  * `autopilot_loop._restage_from_discoveries` now accepts `new_urls` +
    `new_subdomains` and calls `modules.dispatch_apps` with synthesised
    `{"kind":"web", ...}` app_targets so AppSec checks land on the
    `AUTOPILOT-V2-SYNTH` attack path alongside infra checks. Each new
    subdomain spawns both `http://sub/` and `https://sub/` targets.
  * Convergence also waits on new URLs + subdomains before early-exit.
  * 14 new tests covering every parser shape + the full loop plumbing.
- **Phase 25 — four fixes to the gaps surfaced at end of Phase 24:**
  * **Autopilot v2 re-dispatch** (`autopilot_loop._restage_from_discoveries`).
    After each iteration's parse + merge, the loop now runs the knowledge-
    driven modules dispatcher against the newly-discovered services. Resulting
    checks land as a synthetic `AUTOPILOT-V2-SYNTH` attack path; next
    iteration picks them up. The plan now *grows* mid-loop, not just
    re-ranks. Dedup is (host, port, module, check-name); respects the loop's
    `noise_ceiling` + `accept_risk` at append time.
  * **SLM seed corpus** (`slm/seed.py` + `mimir-slm seed`). Bootstraps the
    trace DB with canonical prompt/response rows walked from `docs/*.md`
    methodology, `knowledge_loader` service maps, `tests/fixtures/*.xml`
    nmap outputs, and `evals/scenarios/*.yml`. Every seeded row lands as
    `kind=seed:*`, `model='seed'`, `outcome='worked'` (canon). Idempotent
    re-seed. Readiness is now non-zero from day 1 without waiting for a real
    engagement.
  * **Crucible peer mock** (`tools/crucible_peer_mock.py`). Dev-only stdlib
    HTTP server that implements the HMAC-signed `/slm/peer-opinion` endpoint
    `slm.bridge.query_peer` posts to. Also handles `GET /health` for
    `crucible_bridge.available()`. Deterministic verdict heuristic (ATT&CK
    id -> agree, empty response -> disagree, otherwise unsure) so tests can
    assert against it. Lets Mimir exercise the full peer round-trip before
    the real Crucible endpoint deploys.
  * **Real DPO trainer** (`slm/train_dpo.py` + `mimir-slm train`). Replaces
    the recipe-only approach with an actual trainer. `build_pairs()` turns
    reward-scored traces into chosen/rejected pairs filtered by a
    configurable reward delta (default 0.2). Heavy deps (`torch`,
    `transformers`, `trl`, `datasets`, `peft`) imported lazily inside
    `train()`; `--dry-run` validates the pair dataset without touching a
    GPU. QLoRA-shaped. The GRPO recipe stays in `slm.rl.recipe()` for the
    on-policy option.
  * 15 new tests in `tests/test_phase25_fixes.py` (319/319 total). KB clean,
    9/9 eval scenarios still at 100% recall.
- **Mimir SLM reinforcement learning + mutual teacher training (Phase 24)** —
  the SLM pipeline from Phase 23 gains a reward signal, a GRPO-ready data
  builder, and a bidirectional teacher bridge with Crucible.
  * `slm/reward.py` — scalar reward in `[-1, 1]` per trace from lessons.py
    outcomes + autopilot verdicts + curator label + shape-validator pass
    + optional peer-SLM agreement. Operator-tunable weights via
    `MIMIR_SLM_REWARD_WEIGHTS=` or CLI `--weight k=v`.
  * `slm/distill.py` — teacher-student SFT dataset builder (big local
    model teaches qwen2.5:3b / phi-3-mini student).
  * `slm/rl.py` — GRPO group-sampling + z-score advantage normalisation +
    full trainer recipe (`mimir-slm rl recipe`).
  * `slm/bridge.py` — mutual-teacher bridge with Crucible's SLM over
    the existing HMAC-signed `crucible_bridge`. `export_dump`/`import_dump`
    exchange curated corpora; `query_peer` returns cross-SLM agreement
    `{+1, 0, -1, None}` folded into the reward. Imported rows land as
    `kind=peer:*` with `outcome=NULL` — the peer never curates our data.
  * CLI gains: `mimir-slm reward`, `mimir-slm distill`, `mimir-slm rl export`,
    `mimir-slm rl recipe`, `mimir-slm peer-sync status`/`export`/`import`.
  * Cloud models remain excluded; all RL stays local to the operator's GPU.
- **Mimir SLM training-data pipeline (Phase 23 groundwork)** — `slm/` package
  + `mimir_slm.py` CLI (`mimir-slm`). Opt-in via `MIMIR_SLM_TRACE_DB=/path/to.db`
  (zero cost when unset). Every `qualia.decide` / `qualia.prose` call now emits
  a secondary-scrubbed trace row (prompt, system, LLM output, fallback output,
  `used_fallback`, `validator_passed`, model tag, optional engagement id).
  `vault.redact` scrubs secret-shaped tokens before write.
  * `mimir-slm status`  — corpus snapshot + readiness score (target 500
    curator-labelled `worked` traces).
  * `mimir-slm trace`   — tail recent decisions, filterable by kind.
  * `mimir-slm curate`  — label a trace (`worked` / `no_signal` / `muted`).
  * `mimir-slm export`  — emit curated training JSONL for QLoRA.
  * `mimir-slm train / eval / promote` are documented placeholders (print the
    recipe + prereqs); the engine does not ship a trainer until a curated
    corpus exists. Cloud models remain excluded — all SLM work is local.
- **Autopilot v2 — observe-decide-run loop** (`autopilot_loop.py` /
  `mimir-autopilot-loop`; also `mimir-autopilot --loop N`). Wraps v1 in an
  iteration loop that parses each executed step's stdout via `parsers/`,
  merges new hosts / services / findings back into the engagement JSON,
  re-ranks the queue via `copilot.recommend_from_engagement`, and iterates
  up to `--max-iterations` (default 3) with early-exit when nothing new
  is learned. The gate chain is reused unchanged — every iteration still
  gates on institutional-TLD / ROE / noise / risk / command-safety /
  per-step timeout. `--loop-log FILE` writes a per-iteration JSONL audit
  record; `--lessons DB` applies lessons bias in re-ranking.
- **`parsers/` package** — tool-output parsers feeding Autopilot v2's
  observe step. Ships `parsers.nmap` (default text + grepable `-oG` +
  delegation to `nmap_analyzer` for XML), `parsers.nuclei` (JSONL →
  findings), and `parsers.generic` (regex fallback for IPs, hostnames,
  URLs, CVE references). Every parser is pure, non-raising, and routed by
  command prefix via `parsers._ROUTES` — add a parser by appending a row.
- **Autopilot v1** (`autopilot.py` / `mimir-autopilot`) — the opt-in one-pass
  executor for the staged plan. Default behaviour is unchanged: Mimir still
  stages. Pass `--yes-i-am-authorized` to let it run. Each step passes a
  seven-stage gate chain before fire: institutional-TLD block → ROE scope →
  ROE allowed-window → ROE forbidden-techniques → noise ceiling (opsec.py) →
  risk-tag accept list (default: `safe` only) → command-safety grep
  (belt-and-braces). Verdict per step is one of `executed_ok`,
  `executed_nonzero`, `timeout`, `dry_run`, `skipped_institutional`,
  `skipped_scope`, `skipped_window`, `skipped_forbidden_technique`,
  `skipped_noise`, `skipped_risk`, `skipped_user_declined`,
  `skipped_resume`, `skipped_max_steps`, `aborted`. Supports `--dry-run`,
  `--confirm` (interactive y/N per step), `--resume FILE` (skips steps that
  executed OK on the prior run), `--log FILE` (JSONL tailable log),
  `--ledger DB` (persists to `autopilot_runs` + `autopilot_log` tables),
  `--only-phase` (restrict to one or more phases), per-step `--timeout`,
  `--max-steps` cap, OPSEC-profile pacing between loud steps, SIGINT-safe
  abort (the running subprocess finishes, then the run halts).
- WeasyPrint `pdf` optional extra (`pip install mimir[pdf]`) wiring the PDF
  export path in `reporting.py`; falls back to HTML with a notice when absent.
- `pypdf` `roe-pdf` optional extra so `roe_parse` reads `.pdf` ROE docs.

### Removed
- Legacy `exploits/` dispatcher package (deprecated; conflicted with the
  "no exploit runners" constitution; was already excluded from packaging).

### Fixed
- Force-directed attack graph in `webapi.py` now renders — the inline SVG was
  built but never `appendChild`'d to the host container.

---

## [6.0.0] — Mimir rebrand · public GitHub release

Three themes: unified brand, operator-workflow web app, and the recon /
adversary / knowledge-coverage lifts from four open-source signals.

### Added — operator-workflow web app (`mimir-ops`)
- `mimir_web/` — stdlib-only HTTP app, zero new runtime deps:
  - **Auth**: scrypt-hashed passwords (OWASP 2024+ params; `maxmem=64 MB`);
    HMAC-SHA256 signed session cookies with a server-rotated key; CSRF
    double-submit token; HttpOnly cookies with `SameSite=Lax`.
  - **RBAC**: `admin > lead > operator > viewer` with role-at-least gates.
  - **DB**: SQLite (WAL) — users / engagements / jobs / audit / kv.
  - **Pages**: `/bootstrap` (first setup) · `/login` · `/engagements` list ·
    `/engagements/new` (scope + out-of-scope + windows + noise profile + ROE
    paste → auto-parsed) · `/engagements/<id>` (scope summary + attack-
    initiation form + jobs + audit) · `/engagements/<id>/view` (read-only
    engagement dashboard) · `/engagements/<id>/launch` (background subprocess
    runs `assess.py`) · `/recon` · `/modules` · `/users` · `/audit`.
- `mimir_app.py` — PySide6 (Qt6) desktop console entrypoint.

### Added — intelligence layer
- `advisor.py` — local-Ollama **Planner / Narrator / Adviser**; full operator
  tradecraft (no content filtering — authorized red-team scope).
- `qualia.py` — single routing layer for every qualitative decision; LLM-first
  with deterministic fallback (same output shape).
- `copilot.py` — ranked next-best-actions with reasoning trace; **goal-directed
  strategy** (`--goal domain_admin|full_compromise|foothold|data_exfil|
  ransomware_resilience|wifi_breach`) with bounded ±25 bonus; **lessons bias**
  from past engagements (bounded ±20).
- `llm.py` — stdlib Ollama client; role picks (planner / narrator / adviser /
  embed); cloud models excluded unless `MIMIR_LLM_ALLOW_CLOUD=1`; role-aware
  timeouts.
- `mcp_server.py` — read-only MCP surface over an engagement.
- `crucible_bridge.py` — HMAC-signed bidirectional bridge to Crucible (the
  operator's AI-red-team tool); offline-safe.

### Added — target-driven AppSec coverage
- `web_recon` — subdomain enum + takeover, hidden vhost, CDN/WAF origin,
  GraphQL, web-cache-poisoning.
- `ai_target` — OWASP LLM Top 10 methodology (prompt injection, jailbreak,
  output handling, tool/RAG abuse, model extraction, MCP surface).
- `kubernetes` (ATT&CK Containers), `hypervisor` (ESXi/vCenter/Proxmox/Xen/
  Hyper-V), `identity` (Entra/Okta/Workspace/ADFS), `source` (SAST/SCA/SBOM/
  IaC/CI-CD), `wireless` (Wi-Fi/BLE/Zigbee/sub-GHz).
- `thick_client` extended to macOS (.app/.dmg/.pkg, Mach-O, codesign,
  entitlements, dylib hijack, Keychain) and Linux (ELF, checksec, SUID).

### Added — governance + boundary
- `roe.py` — ROE hard-gates (scope CIDR / hostname / windows / forbidden
  techniques / risk tags / jurisdiction). **Institutional TLD block**
  (`.gov`/`.mil`/`.edu`/`.int` + country variants) wins over operator in-scope;
  override only via `MIMIR_ALLOW_INSTITUTIONAL=1`.
- `roe_parse.py` — regex + LLM dual-extractor over `.md`/`.txt`/`.pdf` → YAML.
- `opsec.py` — per-step noise score 0-10 by ATT&CK id; profiles
  `stealth` (≤3) / `normal` (≤7) / `aggressive` (≤10).
- `vault.py` — AES-256-GCM credential vault with PBKDF2 (600k iter);
  `vault.redact()` log scrubber; **never auto-fills into staged commands**.

### Added — risk + enrichment + lifecycle
- `enrich.py` — CISA-KEV + FIRST-EPSS live feeds, cached + offline-safe.
- `cvss4.py` — CVSS 4.0 vector + band per finding; `/E:A` auto-promoted when a
  public exploit ref exists.
- `exploit_refs.py` — CVE → public exploit **references** (never payloads);
  11 bundled canonical CVEs + optional ExploitDB CSV cache.
- `ct_monitor.py` — Certificate Transparency lookup (crt.sh; cached).
- `lessons.py` — what-worked bias store feeding copilot ranking.
- `ledger.py` — persistent SQLite engagement history + run-diff + triage +
  **checkpoint/replay** (gzipped snapshots across shift hand-offs).
- `timeline.py` — Markdown + SVG stripe from the ledger.

### Added — recon + adversary emulation
- `recon_chain.py` — **5-phase passive-first recon pipeline** (reconftw-
  inspired): passive OSINT → active subdomain → hosts → web → vuln reference.
  22 staged steps, every step carries ATT&CK + risk + noise score + rate-
  limit hints. Tools referenced: subfinder, puredns, naabu, nmap, httpx,
  katana, ffuf, nuclei, dalfox, sqlmap, trufflehog.
- `adversary.py` — **8 Caldera-style adversary profiles** (APT29, APT28,
  FIN7, Volt Typhoon, Lazarus, Conti/LockBit, plus two synthetic
  profiles). `apply_overlay()` non-destructively up-weights copilot actions
  that match an actor's TTP sequence.

### Added — extensibility
- `sdk/` — plugin API: `BaseModule`, `ModuleParams` (stdlib dataclasses),
  `TestHarness` (mock scope + synthetic vault); third parties register under
  entry-point group `mimir.modules`; built-ins win on collision; a broken
  plugin never breaks the engine.

### Added — measurement + quality
- `evals/` — CI-friendly eval harness; 7 scenarios / 102 assertions / 100%
  recall; A/B deterministic vs LLM; non-zero exit on any miss.

### Added — public-release files
- `LICENSE` (AGPL-3.0-or-later), `SECURITY.md`, `CONTRIBUTING.md`,
  `.github/workflows/ci.yml`.

### Changed
- Rebrand across 35 files (`redengine` → `vantage` → `mimir`). Env-var chain
  `MIMIR_* → VANTAGE_* → REDENGINE_*` for backward compat.

---

## [5.x] — Vantage phases 1 – 15

Established the knowledge-driven engine: nmap analyzer, attack-path engine,
46 modules (34 service + 12 AppSec), MITRE ATT&CK Navigator export, 220+
tests, cross-platform packaging (pip/pipx + PyInstaller), ledger + triage.

## [4.x] — Redengine foundation

Initial public-sources inception. CLI-first; staging-only boundary codified.
