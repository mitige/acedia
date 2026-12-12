# ARTEX upstream source inventory for acedia

## 1. Exact source, scope, and method

- **Authoritative tree:** a checkout of [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX) at the pinned revision.
- **Exact commit:** **`e847595863762a17a5772f5601dc235c467f15b2`**, `Merge pull request #1276 from Xeonacid/fix/compose-stateful-guard-env`, authored 2026-12-11T20:21:53+01:00. `git rev-parse HEAD` matched the requested commit and `git status --short` was empty before and after inspection. Upstream was not modified.
- **Method:** offline, read-only inspection of tracked source, tests where they clarify contracts, comments, SQL schema/migrations, all root operational documents and focused files under `docs/`, package manifests, startup/configuration, tool constructors, agent assembly, UI route/page files and detail tabs, Compose/Docker/release assets. No live target, provider, container, database, or network was used. File and symbol counts below come from the pinned tree, not from README claims.
- **Coverage:** 1,799 tracked files. All top-level runtime packages are represented below; groups enumerate production files (tests are evidence, not separate subsystems). Dynamic MCP/server-provided tool names are distinguished from statically defined tools.
- **Important qualification:** design notes describe both shipped and proposed behavior. `docs/managed-execution-scope-and-audit.md` explicitly marks its full audit design partial, `RSI.md` says harness self-modification is not built, and research/plan documents are not treated as implementation evidence.

### Counts used in this reference

- **29 web `page.tsx` routes**, including `/` (a redirect to `/function/tasks`), plus 11 task-detail tabs.
- **84 statically named in-process agent tools** defined by ARTEX (two names have server-side wrappers but count once), **10 tools exposed by the separate `artex-mcp-server` binary**, and **20 additional Norma/framework-facing tool names** conditionally assembled by ARTEX. The exact lists and counting boundaries are in §5.
- **14 bundled `SKILL.md` playbooks**, **142 subsystem rows**, **31 numbered SQL migrations** (`0001`–`0031`) plus the idempotent base `db/schema.sql`, and **9 executable commands** under `cmd/`.
- The subsystem count measures implementation areas, not mutually exclusive features: some rows intentionally revisit a package from a different trust or UI boundary.

## 2. Exhaustive subsystem table

Paths are relative to the root of that checkout unless absolute. “Behavior” includes user-visible effect where applicable; “invariants” records algorithms and constraints worth preserving in a rewrite.

<!-- SUBSYSTEM-TABLE-START -->
| Upstream package/file | Behavior | Notable algorithms / invariants | Inputs / integrations |
| --- | --- | --- | --- |
| **Process, configuration, and API infrastructure** ||||
| `cmd/artex/main.go` | Main panel startup, flags, config snapshot, process exit codes, graceful drain. | Seals sensitive process environment before listeners; default `127.0.0.1:8787`; rejects insecure `-addr` outside private CIDRs unless overridden; signal/cancel handling and 5-minute listener stop, plus agent drain. Optional `-rotate-secrets`. | `config`, `db.Open`, `server.New`, `sandbox`, embedded or external UI. |
| `config/config.go`, `config/task_user_agents.go`, `config.example.json`, `.env.example` | File/env configuration and effective-path resolution. | Env wins: `ARTEX_CONFIG`, `ARTEX_PG_DSN`, component DSN vars, file values. Base directory is executable directory except `go run`; keys never live in browsable data dir. Redacts DSN credentials/query secrets. Per-task UA origins are exact scheme/host/port, validated live at startup. | JSON `database`, `skill_dir`, `task_user_agents`; extensive `.env.example` defaults. |
| `server/server.go`, `server/routes.go`, `server/perm/perm.go` | JSON HTTP API with ~300 method/path registrations, middleware, SSE, settings and orchestration. | Every route gets `Public` or `Authenticated`; a route without a permission is denied, not accidentally public. Global JSON body cap is 32 MiB; API is independent of public SPA static files. | Browser `web/src/lib/api*`, CLI/MCP clients, JWT middleware. |
| `server/auth.go`, `db/users.go`, `db/migrations/0029_users.sql` | First-run setup, login, password change/logout, sessions and break-glass identity storage. | Setup token goes only to stderr; bcrypt password 12 runes–72 bytes; seven-day HS256 bearer JWT with DB-backed `jti`, password version, expiry/revocation and disabled-user checks. Last enabled break-glass account cannot be disabled. `Authorization` only—no session in URL or cookie. | `/setup`, `/login`, auth APIs; `ARTEX_JWT_KEY_DIR`, `ARTEX_TRUSTED_PROXIES`, session cache. |
| `server/server.go` (CORS and SSE), `server/logsink.go`, `db/logs.go` | Same-origin policy, SSE streams, persistent/live backend logs. | Bearer-authenticated SSE (EventSource polyfill in UI), strict same-origin or loopback-development exception; no arbitrary reflected origins. Logs restore recent DB rows into an in-memory stream. | Chat/activity/logout streams, System → Logs. |
| `server/webui_embed.go`, `server/webui_stub.go`, `server/webui_assets.go` | Serves static Next.js UI when built with `embedui`; development stub otherwise. | Exact asset then route `index.html`, `.html`, SPA fallback; immutable caching for content-hashed assets and gzip for compressible content. SPA public, API still authenticated. | `web/out` copied to `server/webui/dist`; release and Docker build paths. |
| `server/ready.go`, health handling in `server/server.go` | Liveness and readiness for operators/load balancers. | `/api/health` public JSON with build and provider state; `/api/ready` performs only a cached 1-second PostgreSQL ping and starts no application work. | Docker/Kubernetes health probes. |
| `server/manager.go`, `server/sandbox.go` | Central runtime manager: stores, traffic/enrichment/proxy/DNSLog/browser lifecycle, shared sandbox executor and current settings. | Settings apply to newly built runtimes; missing required runner fails closed rather than local fallback. Manages capture CA/token and per-task scope refresh. | Agent constructors, sandbox runner, traffic and evidence, DB stores. |
| `server/engine.go`, `server/engine_*.go` | Per-task autonomous loop, pause/resume, worker dispatch, intent completion, endgame settlement, budget accounting. | One planner plus N workers, trigger-driven planning rather than a chat-only loop; all goals proven or explicit timeout/budget settlement controls termination. Crash restore resets orphaned claims to open. Uses task-scoped contexts and named cancellation causes. | `agent.Planner`, workers, PostgreSQL intent store, sandbox, scheduler. |
| `server/scheduler.go`, `db/intent_schedule.go`, `db/tasks.go` | Global task concurrency, delayed intents and persistence. | Worker count is a setting applied to new tasks; intents have leases/schedules and bounded retries; task pause state survives restart. | Task create/control UI, templates and `Auto`. |
| `server/orchestration.go` | Cross-task spawning, inspection and control for orchestrating agents. | Reuses the same per-task stores instead of duplicating graph read logic; `Auto` never receives shell/file/WebFetch, only orchestration/platform/domain tools. | Chat `Auto`, custom agents, task and reporting tools. |
| `db/db.go`, `db/migrate.go`, `db/schema.sql`, `db/migrations/*.sql` | PostgreSQL open/pool, base schema, forward-only migrations and built-in seed data. | Idempotent base schema each startup; advisory lock pinned to one connection; applied filename+SHA-256 must match; unknown future migration blocks old binary; max 32 connections. `schema.sql` and migration `0031_task_turbo.sql` cover the current graph. | `pgx`, PostgreSQL 16; tests use per-package DBs. |
| **Agent roles, orchestration, context, and tool assembly** ||||
| `agent/goals.go`, `agent/planner.go`, `agent/worker.go`, `agent/mainagent.go`, `agent/retester.go` | Goal decomposition, planner intent production, worker execution, task chat and retest roles. | Goals own final reachability statements and constraints; planner writes intents/facts/goals and validates queue; workers execute real tools with 30-minute default budget; main agent is task-local human interface; retester is standalone. | Norma `agentcore`, exploration/asset stores, hooks and traffic/evidence. |
| `agent/prompt.go`, `agent/promptcatalog.go` | Role prompt templates and DB-editable prompt catalog. | `goals`, `planner`, `mainagent`, `worker`, `auto`, `pentest` prompt bodies seeded only if absent. Code-fixed traffic/artifact/untrusted-output tails cannot be removed via UI. `Auto` is dispatch-only; `pentest` is solo planner/executor. | `agent_prompts`, versions, `{{.Goal}}`, `{{.Description}}`, `{{.Now}}`. |
| `server/server.go` (agent/conversation APIs), `server/triggers.go`, `db/triggers.go`, `db/conversation.go` | Built-in/custom agent records, chat conversations, schedules and event triggers. | Custom agents share chat runtime, not planner role. Triggers on cron and findings have persisted enabled state/message and per-run error handling; standalone retester uses an independent conversation. | System → Agent editor, Chat, finding events. |
| `agent/tools.go`, `agent/tools_insert.go` | Core exploration/asset/finding/goal/credential tool implementations. | Compact graph includes lineage/yields, inherited related-task data and limits; write tools require the relevant store/context; direction fingerprints three repeated no-yield attempts as stagnation; exact asset types `root_domain`, `ip`, `subdomain`, `app`, `service`, `endpoint`. | DB graph/assets, intercept rules, findings/evidence, traffic. |
| `agent/toolcatalog.go`, `server/server.go` (tool APIs), `db/tools.go` | Built-in catalog seeds, DB descriptions/schema/default overrides, per-agent binding and custom tools. | Handler and key stay code-owned; DB changes prose/schema defaults and enabled/binding only. General Norma tools are not seeded; coverage tools disappear if coverage disabled. Scalar defaults only; array/object defaults are not merged. | System → Tools, agent assembly, user custom tools. |
| `agent/assembly.go`, `server/assembly.go` | Final tool assembly and deferred discovery. | Base + host + skills/MCP/custom → DB filter/override → optional Tool RAG → finding workflow → panic guard. `mcp__server__tool` schemas are deferred; direct names are listed; skill-gated names unlock only after `Skill`. Tool handlers’ panic becomes an ordinary tool error. | `agent_visibility`, `tools`, MCP and skills, shared browser. |
| `agent/deferred.go` | Deferred-MCP system block and skill unlock restoration. | Names-only skill index capped at 1,200 bytes; global deferred block is last prompt segment with cache boundary covering the full fixed prefix. Resumed sessions replay previous `Skill` calls to restore unlocks. | Norma `RenderDeferredToolsBlock`, `SearchExtraTools`, `ExecuteExtraTool`. |
| `server/orchestration.go` (tool section) | Fourteen cross-task orchestration tools and evidence/report-writing interface. | Explicit task IDs; temporary `ToolSet` redirects graph reads to selected task; pause/spawn are real engine actions, not text suggestions. Legacy report writer takes graph node ID while traffic tools take standalone finding ID. | `Manager`, `Engine`, selected task stores. |
| `server/platform_tools.go` | Platform mutation tools for `Auto`: skills, custom tools, MCP, global asset deletion and MCP status. | DB-defined tool names/config supported, but required-sandbox stdio runtime profiles are administrator-only. Exact-host delete is global and irreversible. | `intercept.PersistenceTools`, System management APIs. |
| `server/customtool.go`, `db/tools.go` | User-defined shell/command/script/HTTP tools. | Four kinds: shell environment alias, direct argv command with placeholders, Python (configured interpreter, generated safe wrapper), HTTP with optional per-key/prompt caching and response redaction. Template substitution is schema-guided; all egress sees guard/sandbox policy. | Tools UI, agent bindings, sandbox/proxy, encrypted custom config. |
| `agent/session.go`, `agent/capture.go` | Norma session construction and full event capture. | Nil tools become empty (prevents unconfined defaults); no background tools with required sandbox or without a shell; coalesces text/thinking deltas into activities; usage, results, tool IDs, cancellation reasons recorded. | Activity/outbox UI, token ledger, side-question snapshot. |
| `agent/compaction.go`, `agent/coldgraph.go`, `db/digest.go` | Cold exploration graph compression into digest nodes. | Hot nodes are live intents, ancestors and direct children; only settled facts/intents become cold. After R=6 rounds, connected/shared-parent groups K≥2 are summarized; minor at 20, major at 8 digests. Signature reuse avoids LLM calls; commit-time liveness recheck prevents folding revived nodes. | Planner rounds, `expand_digest`, graph visualization. |
| `agent/noa.go`, `agent/noa_budget.go` | Optional experimental Norma noa context compression. | Mutually exclusive with built-in compaction; failure warns and falls back; preflight rejects protected context larger than model window. | System Settings → `noa_compaction`, Norma `noaadapter`; archive under `data/noa`. |
| `agent/toolrag.go` | Optional BM25 projection of already-bound tools. | Runs only after binding; never adds tools. Always keeps harness/core/deferred tools; at catalog <20 or empty/error query returns full set; otherwise top K=12, k1=1.2, b=0.75. | `ARTEX_TOOL_RAG`, `_TOPK`, per-goal/intent query. |
| `agent/data_envelope.go`, `agent/untrusted_boundary.go`, `agent/untrusted_prompt.go` | Tags untrusted content and guards prompt-injection across worker/planner/digest paths. | Nonce-tagged boundary defaults on and can only be disabled explicitly; target output is data, cannot create goals/scope/approval; code-owned tails cannot be edited away. | All tool output, MCP text, traffic, worker summaries, third-party scanner input. |
| `agent/spill.go`, `agent/filetools.go`, `agent/filetools_identity*.go` | Bounded tool output and confined file tools. | Read/Write/Edit/MultiEdit/LS/Glob/Grep preserve names/schema but open through `os.Root`; absolute escape, `..`, symlinks and hard-linked input restrictions; Grep does not invoke root ripgrep. Oversized output spills into server-owned unreadable-by-other-task area with explicit pointer. | Work directory, executor uid/gid, Norma capture. |
| `agent/sandbox_shell.go` | Optional five tmux-backed interactive PTY tools inside required workers. | Default off; max 8 sessions, bounded rows/cols/lines/bytes; shell runs in task worker only, never panel fallback. `shell_send` is outside Bash-only argv/static compound scanning, a documented security limitation. | `ARTEX_SANDBOX_INTERACTIVE_SHELL`, runner exec, tmux. |
| `agent/failloop.go`, `agent/antipoll.go`, `agent/gate_constant.go` | Detect deterministic failure, polling, gate-constant and sweep loops. | Same tool+input+error three times stops unless later success; identical read-only response three times interleaved with sleep stops; gate detector requires ≥3 repeated same host/path/status observations; budget-wrapup refusal is excluded. | Capture hooks, operator handoff, facts. |
| `agent/budget.go`, `server/engine_budget.go` | Optional task→intent→planner token/turn budgets. | Tokens=input+output exactly once per metered LLM call (cache buckets not added again); child limit=min(own, parent remaining). Reserve=max(5%, 20k tokens/2 turns); default worker estimate 50k/10 turns, planner 10k/2; forced settlement max 4 turns. Restores lifetime spend from `llm_usage`. | `ARTEX_TASK_BUDGET_*`, `ARTEX_INTENT_BUDGET_*`; off/unlimited by default. |
| `agent/taskclock.go`, `server/engine.go` (settlement/endgame) | Wall-clock deadline, focused final planning and drain behavior. | Seed budget=20% of task/worker budget or 180s when unbounded; below 25% only focused intents. Hard timeouts still use cancellation causes; no claim that token budgets replace wall clock. | Task timeout, worker run seconds, graceful drain. |
| `agent/planner_progress.go`, `agent/planner_focus.go`, `db/planner_progress.go`, `db/planner_focus.go` | Planning wait contracts and historical continuation discovery. | An unfinished goal with no ready/running work needs useful nonduplicate intent or a validated wait referencing existing prerequisites; normal prose is not progress. One immediate recovery, then bounded persisted retry/stalled/needs-attention states. Open goals and full-history candidates outrank recent-only views. | `report_planning_wait`, `list_planning_continuations`. |
| `agent/coverage.go`, `agent/coverage_ledger.go`, `db/coverage_ledger.go` | Records positive, negative, ruled-out and follow-up test outcomes with gaps. | `no_issue_found` needs evidence; `ruled_out`/`not_applicable` need reason; missing metadata remains a visible gap, never a clean verdict. Route-exhaustion claims additionally require full discovery artifact. | `record_coverage`, coverage report, task coverage flag. |
| `db/coverage_frontier.go`, `agent/coverage_frontier.go` | Coverage-mode Active-SLAM frontier and waivers. | Cells=(surface,risk_area,actor), max 2,000/task and 32 risk classes; materialized from in-scope assets×configured+goal classes. `untested` and `running` are open; goal proof/goal_met cannot close coverage mode with open cells unless operator waives with reason. Profiles `web_api`, `auth_access`, `recon_surface`. | Task create/coverage UI, `record_coverage`, reports/MCP. |
| `agent/discovery_gate.go`, `agent/fact_scope.go`, `agent/fact_input*.go` | Evidence gates for route exhaustion and facts. | Exhaustion requires five checks: real wordlist ≥50 entries, nested paths, parameters, method matrix, static docs/JS review. Facts validate source/provenance and scope; `target_response` alone cannot prove goals. | `record_coverage`, `record_fact`, discovery facts. |
| `agent/finding_fingerprint.go`, `agent/triage.go`, `db/finding_dedup_pool.go` | Deterministic and optional decision-model finding deduplication. | SHA-256 over normalized vuln class + sorted assets/host + endpoint/params, ambiguous axes skip matching. Advisory `/v1/systemone` ranks max 10 candidates; threshold default .5; failures fail open; dismissed findings are ignored; IDs are disambiguated. | Findings across related/shared-asset tasks, triage settings. |
| `agent/finding_workflow.go`, `server/finding_workflow.go`, `server/finding_traffic.go` | Tool schema/guidance for traffic binding and reporter lifecycle. | Capture and auto-binding are separate switches, both off by default. Binding-off strips fields/tool and rejects late submissions. Reporter cannot execute/re-probe; reads stored evidence, binds, rereads `evidence_version`, then writes. | Reporter trigger, evidence store, `update_finding_report`. |
| `agent/finding_recorder.go`, `server/finding_traffic.go`, `db/findings.go` | Atomic standalone finding + exploration node + initial evidence registration. | Entire binding fails atomically if any ref/body invalid; initial text still distinguishes standalone `finding_id` and graph `finding_node_id`. Third-party intel is not a confirmed finding; false-positive/duplicate/ignored cannot prove goals. | `db.RecordFinding`, traffic snapshots, reporter trigger. |
| `agent/tools_creds.go`, `db/task_credentials.go` | Agent-declared and agent-created test account credentials. | Passwords sealed and never sent to UI; empty declared password instructs agent to generate/register and save it. Domain scoped. | Task creation and Credentials tab, authenticated tests. |
| `agent/knowledge_tool.go`, `knowledge/knowledge.go`, `knowledge/data/*` | Offline ATT&CK/WSTG/CWE lookup. | Exact ID wins; otherwise all query tokens must match, name/ID scores sort before ID; default 5/max20. Embedded entries: 706 ATT&CK, 133 WSTG, 956 CWE; no runtime fetch. | `knowledge_lookup`, planner and workers. |
| `agent/task_brief.go`, `agent/intent_context.go` | Structured task/intent brief and rich context retrieval. | Explicit node/intent IDs and task identity, related assets/facts/traces bounded by budgets; helps planner/worker avoid reading whole graph into prompt. | `task_brief`, `get_intent_context`, side-question context. |
| `agent/capability.go`, `agent/hypothesis.go`, `agent/egress_denials.go` | Records capabilities, hypotheses and observed network denials as graph facts. | Structured facts have source/confidence and lineage, not silently promoted to scope or findings. Denials provide separate network-policy signal rather than connectivity guesses. | Exploration blackboard, planner facts and coverage. |
| `agent/bbot_ingest*.go`, `agent/scan_ingest*.go` | Bounded ingestion of BBOT JSONL and Nmap/Nuclei/httpx/ffuf output into facts/assets. | File confined to run directory; no symlink, `..`, nonregular or hardlink; line 64 KiB, file 256 MiB and 50k records limits; dedup facts. `scope_distance==0` supports assets only through `insert_assets`; all else stays `third_party_intel`. Nuclei match is never auto-finding. | `ingest_bbot`, `ingest_scan_output`; formats `nmap-xml`, `nuclei-jsonl`, `httpx-jsonl`, `ffuf-json`. |
| **PostgreSQL domain model and evidence** ||||
| `db/schema.sql` | Defines asset, exploration, task, provider, tool, approval, notification, side-question and coverage records. | Task/global asset and per-task exploration graphs are linked through anchors and task-asset links; finding rows persist across task deletion by default. | `db/assets.go`, `db/exploration.go`, `db/tasks.go`. |
| `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` | Global normalized asset graph, automatic company attribution and task linking. | Upsert side effects maintain root/domain/IP/service/endpoint relations and task provenance. Company scope mutation and asset write share a transaction. Only operator-approved domain/IP/CIDR company grants become egress; ICP/keyword grant no network access. | `insert_assets`, ScopeSentry, enrichment, task scope and dashboards. |
| `db/asset_dsl.go` | Asset search DSL compiler. | `AND` binds tighter than `OR`, parentheses, comparisons, bare text and max expression/token limits; only known fields become SQL identifiers, values parameterized. `type` is separate. | Assets and task-assets pages, `list_assets`. |
| `db/asset_intercept*.go` | Global/task allow/block rule storage, canonicalization and matching. | Kinds: exact/suffix/fuzzy domain, exact/fuzzy IP, exact/fuzzy URL, CIDR. Deny applies before allow and resolved addresses; rule precedence by specificity then priority/ID; invalid CIDR/IP/domain rejected. | Asset Interception UI, target gate, `insert_assets`, sandbox deny rules. |
| `db/exploration.go`, `db/exploration_sources.go` | Per-task graph nodes/edges/activity, inherited graph and intent lifecycle. | Intent claim TTL=90s, heartbeat=15s, random unclaim fence; CAS conflicts vs lost-claim errors differ. NUL/invalid UTF-8 sanitized before PostgreSQL; cancellation cleans only descendants with no outside supporter. | Planner/worker, related-task blackboard, SSE. |
| `db/activity_outbox.go`, `server/broadcast.go` | Durable, gap-aware per-session activity history and live streaming. | Outbox merges a snapshot cursor with new SSE frames, deduplicates by `(session,seq)`; supports lazy reverse pages rather than unbounded replay. | Sessions/Broadcast tabs, approval focus, Todo popover. |
| `db/findings.go` | Standalone finding persistence, triage/report states, filtering/statistics and export data. | Triage states nine; report states `none/submitted/accepted/rejected/duplicate`; verification separate from triage. Dismissed findings excluded from total/proof. Sorted filtering uses whitelist. | Findings pages, reports, notifications, lessons. |
| `db/findings.go`, `db/finding_verification.go`, `report/quality.go` | Proof-level, verification status and rationale/counterevidence semantics. | PoE 0–4; L3 minimum for verified. `missing row`, `lookup failed`, and “row exists but unverified” remain distinct. Evidence/report versions differing means stale report. | Findings export, task report, report writer validation. |
| `db/finding_traffic.go`, `db/finding_traffic_archive.go`, `db/finding_assets.go` | Ordered many-to-many finding↔asset and finding↔traffic evidence links. | Evidence roles baseline/proof/verification/supporting; ordered notes and versioned optimistic conflict checks; same binding append is idempotent and does not overwrite note; inherited evidence read-only. | Finding detail, exports, `prove_goal`. |
| `evidence/store.go` | Immutable content-addressed request/response evidence store independent of disposable traffic. | Snapshot hash binds exact bytes+metadata and pre-provenance URL; fsync file and parent before visibility; existing files reverify; orphan GC after 24h grace; one coordination lock for consistent global operations. | `traffic.ReadEvidence`, finding records/export/GC, task archives. |
| `evidence/exportverify/verify.go`, `cmd/artex-evidence-verify/main.go` | Offline `md-zip` verification with independent SHA-256 pin. | No extraction/network/DB; checks ZIP integrity, manifest identity and bodies, unknown fields prevent recomputation warning. Does not establish finding truth/authenticity or completeness. Exit 0 pass/no bindings, 3 if bindings required but absent. | Downloaded findings ZIP. |
| `db/finding_retests.go`, `server/finding_retests.go`, `agent/retester.go` | Independent retest sessions, history and verdicts. | One active run per finding; statuses pending/running/completed/failed/stopped; verdicts reproduced/fixed/inconclusive only on completed runs. Original evidence and reports retained. Supplied notes are operator input. | Findings/Retests UI and outbound MCP retest action. |
| `report/report.go`, `report/findings.go` | Task and per-finding Markdown reports and CSV/JSON exports. | Severity order, excluded triage labels, quality assertions and stale report notice share one renderer; full finding report uncapped, task inline report capped at 8 KiB with explicit note/fence repair. | Task Report tab, findings export, optional evidence ZIP. |
| **Traffic and transport implementation** ||||
| `traffic/traffic.go`, `traffic/capture.go` | Recording HTTP(S) MITM proxy, SQLite exchange index and tool interface. | SQLite under data traffic `_index`, bodies inline below preview or content-addressed blobs with refcounts; body access is audited; tracks request/rewrite/stream metadata; `SetSensitiveDataMask` redacts selected headers. Capture token protects audit access, not SPA UI which reads through admin API. | `go-mitmproxy`, agent proxy env, Traffic page/API and traffic tools. |
| `traffic/ca.go`, `traffic/cakey_*.go` | Persistent local MITM root CA and leaf certificate cache. | RSA-2048 CA valid 3 years; secure `os.Root`+exclusive create/no-follow; existing key never overwritten and orphan cert without key refused; leaf cache max100. PEM key0600, cert0644. | Worker/browser trust bundles, replay, capture chain. |
| `traffic/encoding.go`, `traffic/evidence.go` | Complete body/legacy evidence reads and normalization. | Inline or hash blob plus legacy request.http/response.http fallback; validates paths; synchronized read prevents delete/read race; optional latest response status/length/SHA-256 for gate detection. | Evidence snapshots, diff_identity, rewrite provenance. |
| `evidence/store.go` (plus `db/finding_traffic*.go`) | Evidence staged exports and archive imports independent of hot traffic retention. | `finding_traffic_bindings` points to snapshots, not required hot exchange; all bodies private before response begins; import commits refs before reclaiming only unreferenced hot bodies. | `traffic/archive.go`, task restore, retention. |
| `traffic/archive.go` | Portable traffic archive v1/v2 with exact-host export/import. | Holds writer lock for consistent rows+blobs; deterministic `(ts,id)` exchanges, sorted distinct rewrite IDs and blobs; v2 records rewrite provenance without fabricating original rule snapshot; existing hot rows win. | Task archive package/restore. |
| `traffic/replay.go` | Operator-edited HTTP request replay through recording proxy. | Input 8 MiB, 200 headers, output 2 MiB; no redirects; drops hop-by-hop/framing headers; exact URL Host preserved and header canonicalization; new target still gate-checked. Single-use nonce bypasses rewrite only when explicitly requested. | Traffic replay panel and proxy. |
| `traffic/rewrite/*`, `traffic/rewrite_flow.go`, `db/traffic_rewrite.go` | Enabled declarative request/response rewrite rules and provenance. | New rules disabled; priority ASC then ID ASC (highest priority last wins), atomic per rule and fail-open on error; cannot change scheme/host/port, framing, Host or Proxy-* headers; body 1 MiB/text only. Sensitive fields HMAC-masked and excluded from FTS/sharing. | Capture proxy, traffic archives, evidence tags; management API (no dedicated rule-management page). |
| `traffic/hookvm/*`, `server/traffic_hooks.go`, `db/traffic_tamper_hooks.go` | Optional operator-only constrained-Go tamper hooks and dry runs/version rollback. | Kill switch off by default; declarative rules first, hooks second; deterministic AST/VM max100k steps/4MiB/depth32/25ms per hook/100ms phase; errors atomically roll back and fail open; created disabled, source+matchers sealed, 20 revisions. No model tool exposure. | `ARTEX_TAMPER_HOOKS_ENABLED`, Traffic Hooks tab. |
| `traffic/external.go`, `server/traffic_ingest.go`, `extension/*` | Browser debugger extension ingests operator-driven tab traffic. | Manifest V3 debugger/storage/tabs/all_urls; batches 10 (API max50), body cap256KiB, max500 in-flight requests, skips binary MIME and strips credentials from query; unsent in-memory queue is lost on browser restart. Server 32MiB request cap. | Chrome extension → `POST /api/traffic/ingest`. |
| `traffic/har.go`, `server/traffic_har.go` | HAR 1.2 import/export with filtering and round-trip IDs. | Import max32MiB/2000 entries, valid entries survive per-entry errors; `_artexExchangeId` preserves identity, external ID deterministic SHA-256 recipe, existing hot rows win. Export max2000 entries, 20MiB raw headers/bodies and 31MiB JSON; truncation explicit. Capture rewrites not applied on import. | Traffic page import/export and external DevTools/proxies. |
| `traffic/stream.go` | WebSocket/SSE handshake and directional message evidence. | Messages have seq/direction/type/event/size/preview/blob/truncated metadata and pagination; oversized content spills by SHA-256. Traffic tool retrieves recorded messages without network sends. | Traffic record inspector, `traffic_messages`. |
| `traffic/identity_diff.go` | Compares two recorded authorization-test exchanges. | No network or credential/body values returned; compares method/URL/noncredential headers/body/status and top-level JSON field names; body≤1MiB; gzip/zlib/Brotli decoded; large JSON IDs precise. Incomplete or rewritten evidence blocks body comparison; never proves IDOR by itself. | `diff_identity`, `docs/identity-diff.md`. |
| `traffic/fts_queue.go` | Asynchronous body full-text indexing. | Only unsensitive unrewritten-or-provenance-appropriate content is indexed; deletion/GC cleans queue; full-text query requires body term length≥3 and host constraint. | `traffic_search`, Traffic filters. |
| `traffic/socks5.go`, `traffic/raw_tcp.go` | Opt-in loopback SOCKS5 CONNECT and raw TCP recording. | Off by default and requires recorder; only CONNECT; target gate + noise then pinned dial; 64 concurrent streams, 4MiB/direction captured with exact total byte counts/truncation, half-close support. Username auth carries pace marker, not credential verification. | `ARTEX_SOCKS5_*`; `raw_tcp_streams` SQLite. |
| `traffic/socks5_udp.go`, `traffic/raw_udp.go` | Opt-in SOCKS5 UDP ASSOCIATE with raw datagram recording. | IPv4-first, no fragmented datagram reassembly, client/source pinning and per-datagram target checks; max1000 datagrams and 4MiB per association; closes with TCP control connection. Denied datagrams dropped, never recorded as forwarded. | `ARTEX_SOCKS5_UDP_ENABLED`; `raw_udp_datagrams`. |
| `traffic/transparent*.go` | Opt-in Linux IPv4 transparent TCP listener using `SO_ORIGINAL_DST`. | No firewall mutation by ARTEX; rejects non-Linux, IPv6 and self-redirect; gate applies IP/CIDR only; stores in same raw TCP store with shared bounds. | `ARTEX_TRANSPARENT_TCP_*`, operator iptables/nftables. |
| `traffic/pace.go`, `egress/pace.go` | Paces Bash through marked recording-proxy connections without double-governing native HTTP. | Proxy userinfo `artex-pace` identifies marked Bash calls; no pacing on off; wait applies token+jitter but no slot/cache/retry. Best effort only when command uses proxy. | Worker `proxyEnv`, `intercept` hook `AfterDial`. |
| **Security, approvals, and execution isolation** ||||
| `intercept/intercept.go` | User-configured PreToolUse rules and pending decisions. | Priority highest first, allow/deny/ask; first-match with special persistence/target handling; malformed dynamic compound command becomes possible match (fail closed for deny, never auto-allow allow). Store errors block. `argvAllow` is simple-command-only; compound evaluator covers pipelines/lists/heredocs/wrappers with depth/candidate/step bounds. | DB intercept rules, Norma hooks, approval records. |
| `intercept/alwaysallow_denylist.go` | Prevents unsafe persistent argv allow rules. | Allow applies only Bash single simple commands and exact derived prefixes. Interpreters, launchers, package managers, VCS, scanners, orchestration and destructive programs are code-denylisted independent of DB. | “Always allow” approval action, seeded persistent tool guard. |
| `intercept/persistence.go`, `db/intercept_persistence_seed.go` | Mandatory approval for persistent skill/tool/MCP changes. | Matching deny wins; otherwise built-in ask; user allow cannot skip approval; `HumanOnly=true` even in Turbo. Only console can disable those rules. | `create_*`, `update_*` skills/custom tools/MCP. |
| `intercept/target_extract.go`, `intercept/target.go` | Extracts declared network targets from shell/tool JSON with bounded lexical scanners. | Unknown tools scanned by default; known local/platform/no-target list explicit. Bash detects URLs/IP:port/host:port/CIDR but not arbitrary bare filenames. Declared-target extraction is not proof against undeclared network access. | Bash, shell, Monitor, WebFetch, custom/MCP, deferred unwrapping. |
| `intercept/target_gate.go`, `intercept/target_request.go` | Per-target approval requests and pins. | Deny checked pre/post DNS; max5 unpinned targets/call; pending expiration and one-decision atomic revision; pins bind exact addresses and port (0=all ports), IP sets are never merged across pins. `name_only` applies only proxy CONNECT/SOCKS validation. | `ApproveTarget`, `TargetPin`, global/task block rules, exemptions. |
| `intercept/target_dial.go`, `intercept/target_redirect.go` | Final-dial DNS pinning and redirect validation in native HTTP paths. | Rechecks hostname and freshly resolved addresses against covering pin/block rules, dials selected compared address; redirect hop re-evaluated with parent reservation and cannot silently leap origin/scope. | `PinnedDialer`, WebFetch/custom tool/enrich/browser guard. |
| `guard/guard.go`, `intercept/closed_judge.go` | Wires global + task rules, target gate, optional judge and audit/failure attribution. | Planner/mainagent target-only mode uses built-in deny+target gate only; workers/chat use full rules and 2,000-entry audit ring. Deterministic rule match outranks fallback model; fallback require labels required+pass+caution supported; require label unsupported→caution. | `intercept`, `agent.session` pre/post hooks. |
| `intercept/closed_judge.go`, `intercept/prompt.go`, `intercept/review_context.go` | Optional structured model judge when no rule decides. | Independent configured model, bounded sanitized context and closed decision contract; assistant thinking/prose is not authorization. Provider failure cannot silently auto-approve; approval records identify model source. | LLM profile/provider, approval history. |
| `intercept/risk.go` | Deterministic pending-action risk display. | 0–100 low<30/medium30–69/high≥70; additive shell patterns, base shell10, destructive+60, scanners+30, file writes30 (+40 sensitive), unknown/MCP≥30. Score recomputed at read, not stored. | Approval UI, judge/Telegram summaries. |
| `intercept/stateful_guard.go` | Baseline-before-mutation and one-mutation-writer-per-(task,host) lease. | Default on; mutation requires a recorded read-only baseline; lease heartbeat default TTL900s (>Norma600s tool timeout), stale reclaim; reentrant same holder, queue caps1024/waiter16; `wait_for_lease` default120s cap300s. | Bash/custom HTTP/WebFetch, `lease_status`, `wait_for_lease`. |
| `db/turbo.go`, `server/task_control.go` | Optional per-task Turbo automatic acceptance. | Turbo is locked atomically against pending/task updates; never decides `human_only` or no-task requests; target approval uses same transaction/pin semantics as human and records actor `turbo`. Target gate disabled produces system denial. | Tasks table `turbo`, approval UI. |
| `db/intercept_execution.go`, `db/intercept_detail.go`, `db/intercept.go` | Immutable approval history, execution focus and sanitized audit details. | Single-use pending→terminal transition; preserves rule name/config digest, timeout, exact tool input, target snapshot, actor class, rule revision; late/duplicate decisions cannot reopen. Model/user timeouts are distinguished from operator denials. | Approval Records, task/chat approval drawer, exports. |
| `sandbox/types.go`, `sandbox/validate.go`, `sandbox/client.go`, `sandbox/runner.go` | Runner protocol, config, auth and bounded Exec API. | `required` default, `off` explicit degraded; token mandatory and constant-time compared on every endpoint; direct Unix Docker socket only, ambient proxy off; API bodies≤1MiB, responses≤4MiB, exec streams≤1MiB each, timeout≤1h. Retry only DNS/dial and GET 5xx. | `/v1/health`, `/exec`, `/kill`, `DELETE`, `/mcp`. |
| `sandbox/docker.go`, `sandbox/proxy.go`, `sandbox/policy.go` | One worker and scoped egress proxy per task plus network lifecycle. | Worker uid/gid10001, read-only root, cap-drop all/no-new-privileges, 2g/2CPU/512PID, `/workspace` only plus approved RO extras, internal network. Egress resolves with DNS pinning and deny-before-allow; mixed DNS chooses allowed address; no direct external route by removing env. Deletion kill-before-network and preserves failed-cleanup state. | Docker daemon through runner, per-task proxy, `egress.jsonl`, capture chain. |
| `sandbox/never.go`, `internal/managementnet/addresses.go` | Hard-denied management and metadata address ranges. | Includes loopback/unspecified/link-local/private policy defaults plus `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, NAT64/6to4 and Alibaba `100.100.100.200`; integration exceptions cannot open metadata or management overlay. | Egress policies, model listing/notifications SSRF validators. |
| `sandbox/extra_binds.go` | Operator-approved extra read-only bind mounts. | Empty root allowlist denies; host root must identity-mount into runner RO; source canonicalized and cannot be socket/device/FIFO or protected dirs; container target strictly `/mnt/extra/...`, never `/workspace`; `:rw` refused. | `ARTEX_WORKER_EXTRA_BINDS`, `_ROOTS`. |
| `cmd/artex-exec-wrap/main.go`, `cmd/artex-nmap/main.go` | Worker-process supervision and proxy-only TCP connect scanning. | Wrapper reaps children, kills uid with signal escalation and direct exec timeout. nmap supports only connect mode; scans ≤1024 targets×ports, default16 in flight; open only on successful SOCKS connect, everything else `inconclusive`, never inferred closed/filtered; raw SYN/UDP/ICMP rejected. | Worker image `PATH`, egress SOCKS5, Nmap XML ingest. |
| `agent/filetools_identity*.go`, `server/execpriv*.go`, `server/isolation*.go` | Drops local execution and file access to executor and lockdown checks. | Executor uid/gid10001 default; keys/config not readable; root-owned data layout permissions; privileged panel has DB/API keys but not direct agent shell in required mode. Startup isolation self-test can be bypassed only explicit `ARTEX_ALLOW_UNISOLATED=1` with loud warning. | Local exec shim, file tools, Docker security model. |
| `agent/sandbox.go`, `agent/webfetch.go`, `server/mcp_sandbox.go` | Applies required-sandbox scope to Bash, WebFetch and MCP rather than only shell. | Refreshes scope/deny per operation and fails when policy unreadable; redirect checks and proxy dial use task policy dynamically. Task MCP cannot cross task IDs and no panel fallback; remote result `Extra` stripped. | `SandboxRunInfo`, runner, scope approvals. |
| `agent/network_access.go`, `docs/network-access.md` | Explicit model declaration for new task network access. | No DNS or connection; returns in_scope/approval_pending/denied. Creates unapproved `agent` scope row; operator adding same host upgrades approval. Includes all ports/subdomains; changes on later operations only; failed refresh blocks execution. | Task Overview scope UI, required proxy. |
| `mcphttp/client.go`, `mcphttp/ssrf.go` | Remote Streamable HTTP and legacy SSE MCP clients. | Protocol 2025-11-25 with 2025-06-18 fallback and legacy 2024-11-05; configured env map supplies headers including Authorization; 8MiB cap; same-origin redirects/endpoints only; optional insecure TLS; sandbox/unmanaged egress validators. | `mcp__server__tool`, remote MCP/ScopeSentry/GSC. |
| `sandbox/mcp.go`, `sandbox/docker_mcp.go`, `cmd/artex-mcp-bridge/main.go` | Administrator-profile task-scoped stdio MCP containers. | No task-selected image/command/mount; max16 profiles; per-task+server serialized persistent session, profile fingerprint replaces changed config; no replay after failed call. 900KiB calls, split base64 argv chunks, no credential-style env vars. | `ARTEX_MCP_PROFILES_FILE`, Docker init, REA 6.8.0 example. |
| **LLM providers, recording, and telemetry** ||||
| `agent/provider.go` | Standalone env provider and DB profile construction, transport wrapping and connection test. | Formats `anthropic`, `openai`, `openai-responses`, `ollama`, `bedrock-gateway`; env `ANTHROPIC_*`, `OPENAI_*`, `ARTEX_LLM_*` fallback. No configured provider means engine idles, UI runs. Stream defaults true; output window default 200K compaction floor 32K compaction math. `Complete` and `Stream` observed separately for tool/thinking support. | Norma provider, `llmrec`, optional proxy, retry, health pool, affinity. |
| `agent/bedrock_gateway.go` | Adapts Anthropic Messages requests to AWS Bedrock InvokeModel and compatible Chat Completions gateways. | HTTPS required except localhost HTTP, bearer required; custom headers≤8KiB/20, reserved auth/host/API fields rejected. AWS eventstream decode, thinking disable maps seven Bedrock fields plus type; on Anthropic-body rejection switches once to Chat Completions shape, never host redirect. | Optional provider API key/proxy/custom endpoint. |
| `llmpool/pool.go`, `llmpool/health.go`, `db/llmhealth.go` | Profile chain/failover with priorities and persistent circuit breakers. | Active/profile-bound head outranks priorities, equal ranks rotate; insufficient context members skipped. Failover only before any stream event; after output never replay elsewhere. Hard errors trip once; transient default3; cooldown 1m/5m/30m or overrides; UI Recover now resets persisted state. | `llm_profiles`, `task_llm_profiles`, agents and health UI. |
| `llmpolicy/policy.go`, `agent/session_affinity.go`, `docs/maas-cache-affinity.md` | Provider-specific session header/cache-key policy and TokenHub recovery. | Only exact HTTPS hostname+port443+path/format matches get auto behavior; unknown hosts get no auto hints. Modes off/auto/custom/session independently normalized. `prompt_cache_key=session` only OpenAI formats. TokenHub 410 code can retry once after clearing/recovering binding, per-provider/origin/session max4096/24h. | LLM settings policy preview, connection test, profile storage. |
| `llmrec/llmrec.go`, `llmrec/capture.go` | Decorates every provider call to persist request/response metadata plus optional raw bodies and usage. | Off until `llm_record` enabled; errors and abandoned streams recorded; streaming terminal usage merges deltas without double counting. Bodies switch back on after `Complete` too. Diagnostic view names task/agent/model/provider and timings. | LLM Recording page, `llm_usage` and budget metering. |
| `llmrec/context_telemetry.go`, `db/llm_context.go`, `docs/context-telemetry.md` | Default-on size-only LLM context composition metrics. | Independent of raw recording; stores no prompt/tool/message bodies. Measures static/dynamic system split, tools/messages bytes/counts, last message, tool result subset, cache usage; one insert/call and can be disabled. Optional worker cache-prefix split is byte-identical when off baseline. | `ARTEX_CONTEXT_TELEMETRY`, `_BOUNDED_CONTEXT`, `_CACHE_PREFIX`, `_COMPACTION_MEMO`; `/api/llm/context/*`. |
| `agent/session_affinity.go` | Adds logical session ID headers/body cache hints without leaking them into diagnostics. | Base session ID is transcript identity; custom header never overrides auth/host/cookie reserved names; proxy preserved; header values withheld from test status/log. Recovery and redirect rules do not broaden origins. | `llmpolicy`, profile model. |
| `db/config.go`, `db/llmretry.go`, `db/llm_usage.go` | Persistent LLM profile/retry/usage model. | Stores formats, API base/key/proxy/thinking/stream/window/max output/affinity/retry and priority. Cost breakdown includes input/output/cache read/cache write/agent. Default retries follow SDK with globally and per-profile bounded overrides. | System → LLM, tasks, dashboard, LLM judge/failover. |
| `agent/providerstop.go`, `agent/planner_progress.go` | Provider stop/refusal tracking for agent loop health. | Anthropic `refusal` and OpenAI `content_filter` are structural stop reasons, not parsed prose; automatic retry/failover does not reinterpret as task failure or approval. | `llmrec.WithStopSink`, planner settlement. |
| **Other user-facing integrations** ||||
| `notify/notify.go`, `notify/channel.go`, `notify/filter.go` | Event filtering and channel abstraction for finding created/status changed. | Stateless channels shared concurrently; severity unknown never passes an explicit threshold; event filters include tasks, classes, min severity, status transitions and keywords. | PostgreSQL outbox/delivery log, all adapters. |
| `notify/http.go`, `notify/mask.go` | Shared outbound HTTP validation, redaction and SSRF boundary. | Mismatch destination invalidates dependent secret linkage so editing URL cannot forward old Authorization to new origin. Redirects blocked for sensitive transport; private/internal addresses require exact host:port `ARTEX_NOTIFY_PRIVATE_ENDPOINTS` entries. Response snippets quoted/redacted. | All HTTP notification channels and test connection. |
| `notify/dingtalk.go`, `notify/feishu.go`, `notify/wecom.go` | DingTalk/Feishu/WeCom bot messages. | DingTalk optional `timestamp\nsecret` HMAC-SHA256/base64 signing query; Feishu optional timestamp+sign HMAC key; payload escaping and platform-size-aware whole-item packing. | Bot webhook credentials and signatures, delivery history. |
| `notify/slack.go`, `notify/teams.go`, `notify/telegram.go` | Slack Incoming Webhook, Teams Workflows Adaptive Card and Telegram HTML messages. | Slack webhook JSON text/mrkdwn; Teams message attachment content type; Telegram token only in URL, optional custom base, HTML escaping, rune-limited packing. Telegram 429 retryable vs config permanent. | Respective external APIs. |
| `notify/email.go` | SMTP email with implicit TLS or STARTTLS and complete HTML message. | Dial10s/session45s, TLS≥1.2, never sends SMTP auth on unencrypted connection unless localhost library exception; 4xx retry vs 5xx permanent; RFC2047 subject and base64 wrapped body prevents dot-stuffing. Internal-address dial guard applies to SMTP too. | SMTP host/port/credentials/recipients. |
| `notify/webhook.go` | Generic custom-method/header/body-template JSON webhook. | GET/POST/PUT/PATCH only; user Go template with `json`/`jsons` helpers must render valid JSON; GET sends no body; full batch delivered. | Arbitrary JSON receivers, also Slack/Mattermost/Discord-like systems. |
| `server/notifier.go`, `server/notify_api.go`, `db/notification*.go` | Durable notification events, pending outbox, digest/serial queue, delivery/retry log. | Per-channel eligibility snapshot and transactions; messages never include full evidence/captured bodies; channel rate/min and digest windows, per-item/count caps, test channel and delivery status/errors. Old/cleanup retention handled by DB/server. | Notifications page, report URL/link-back, `notification_deliveries`. |
| `chatbridge/*`, `server/chatbridge*.go` | Inbound Telegram bot, selected-task chat and approvals. | Long polling only no inbound listener; both chat and optional group user allowlists default deny; allow changes restart generation and drop stale updates. `/tasks`, `/task`, `/pause`, `/resume`, `/findings`, `/whoami`, `/help`; selected chat persisted. Approval buttons single-use, selected-chat only, 30min expiry; never evidence bodies/credentials. | Telegram Bot API, task main agent, approval records, link-back setting. |
| `server/dnslog.go` | Global Interactsh-compatible DNSLog/OAST allocation and polling. | Requires one configured server+callback domain; no public discovery/fallback, redirect following, HTTP downgrade or ambient proxy. Per-owner16/global128 sessions,1h TTL in memory, response2MiB; `create/poll/close`, poll≤16 events/24KiB, bounded field clipping. | System Settings DNSLog, `dnslog` tool, global code-owned OAST prompt policy. |
| `server/sync_scopesentry.go` | ScopeSentry MCP-backed asset synchronization workbench. | Creates MCP row `ScopeSentry` with `X-API-Key`, status and tool discovery; list projects/tasks via direct backend MCP call bypassing agent permission only for operator batch. Maps subdomains/apps/services to global asset graph, 5,000/type target cap, company scopes created unapproved (no egress). | `/function/sync`, `mcphttp.Client.Call`, external ScopeSentry. |
| `ghidra/client.go`, `agent/tools_ghidra.go` | Optional static native-binary analysis sidecar and seven tools. | `ARTEX_GHIDRA_URL` optional, bearer optional, no ambient proxy/cross-host redirect, upload512MiB, response8MiB, tool96KiB. Upload path confined; repeated bytes reuse job id; analysis never executes uploaded binary. | `docker-compose.ghidra.yml`, unauthenticated network-local default sidecar. |
| `skills/gsc-sast/SKILL.md`, `skills/rea/SKILL.md`, `sandbox/rea/*`, `Dockerfile.mcp-rea` | Playbooks and packaging for GSC and REA static analysis integrations. | GSC verifies findings in bubblewrap, never `GSC_ALLOW_HOST_POC`; REA example pins 6.8.0/JDK21/JADX, task-scoped admin profile, shared `/workspace`, no emulator/ADB/Ghidra provisioning implied. | Remote `mcp__gsc__*`, `mcp__rea__*` dynamic tools. |
| `skills/playwright-cli/SKILL.md`, `server/sharedbrowser*.go`, `db/browser_mcp.go` | Seeded browser MCP plus live shared Chromium operator takeover. | `ARTEX_SHARED_BROWSER` default off; Chrome args forbid remote debug address change except explicit lock timeout; external managed browser egress proxies set. SSE screencast, URL/back/forward/reload/new/close tab; hold-for-human pauses agent tools while preserving same profile/tab/cookies. | `mcp__browser__*` tool names by discovery and the shared-browser start lock. |
| `archivestore/s3.go`, `server/task_archive_remote.go` | Optional S3-compatible cold task archive backend and recovery journal. | No unencrypted mode; SSE-S3 default or KMS ARN validation; HTTPS endpoint except loopback test; full-object size+SHA256+encryption metadata readback, ETag-pinned ranged chunks≤8MiB/5 attempts. Outbox never deletes only local package before DB/object invariants allow; crash recovery cleans uncommitted versions. | AWS SDK credentials or instance roles, `artex-archive-check`. |
| `server/task_archives*.go`, `db/task_archives*.go` | Archive/create/restore/delete task data, traffic/evidence and graph. | Archive manifest v3 freezes task source; validates paths/hashes, graph/task assets and method+path traffic; does not reactivate task automatically after restore. Restored agent/auto scope requires fresh approval; inherited evidence maps containing source-finding id. Local or S3 URI. | Tasks archive panel, evidence/traffic archive, side-question persistence. |
| `server/update_check.go` | Optional latest-release banner. | Only `ARTEX_UPDATE_CHECK` enabled performs request; GitHub latest release API at most once/24h including failures; generic UA, no credentials or identifiers; prerelease/non-numeric dev not compared as older. | GitHub Releases external service. |
| `enrich/enrich.go` | Non-LLM asynchronous DNS/HTTP asset enrichment. | Queue1024, per asset 5-minute cooldown, default4 workers; A/AAAA/CNAME via dnsx only with explicit/system resolver (no public hardcode), HTTP body≤1MiB and no redirect. Same target/scope/pinned dial and egress controls; DNS resolver itself is separate egress boundary. | `ARTEX_DNS_RESOLVERS`, asset graph, capture proxy. |
| `internal/testnet/testnet.go` | Internal test-only network/HTTP fixture helpers. | Not production feature; provides controlled local target fixtures for security tests. | Go tests only. |
| `hardening/*`, `egress-guard/*` | Deployment hardening examples and network-level egress list setup. | Separate operator-managed scripts/list config, not a second core enforcement path; production scoped proxy remains `sandbox/policy.go`. | Shell/iptables/nftables and DB hardening notes. |
| `server/ssrf_verification.go` | Operator-defined single SSRF/OAST verification destination and code-owned usage guidance. | Empty setting is off; on save/read the server never resolves/fetches/normalizes/follows the URL. Absolute HTTP(S), no credentials/fragment/whitespace, max2048. Agent prompt must use exact path+query, cannot substitute public callback service, and callback alone is not proof of target-side SSRF. | System Settings SSRF card; server egress and DNSLog remain separate. |
| `db/cors_verification.go` | Machine-verifiable CORS proof on captured evidence. | Fetch/browser serialized origins validated byte-for-byte incl. lowercase scheme/canonical IP/omitted default ports; multiple valued headers fail closed; wildcard with credentials rejected; otherwise ACAO must exactly equal Origin. `IsCORSFinding` checks canonical vuln class token. | Bound evidence headers and finding verification/report writer. |
| `server/task_outcome.go`, `db/task_outcome.go`, `db/lessons.go`, `db/skill_gaps.go`, `server/skill_gaps.go` | Read-only outcome/cost baselines, deterministic shadow lessons and capability backlog. | Outcome records findings/retests/tokens/tools/skills/time without changing behavior. Lesson admission needs cue+action+live evidence; status reversals retract atomically. Company-scoped retrieval is bounded and rendered as data. Skill gaps aggregate `found=false` misses with hits for rates; no automatic prompt or skill creation. | `/api/tasks/{id}/outcome`, `/lessons`, `/api/skill-gaps`, `ARTEX_RSI_LESSONS`. |
| **Web application and shared UI infrastructure** ||||
| `web/src/navigation/sidebar/sidebar-items.ts`, `web/src/app/(main)/_components/sidebar/*` | Main navigation, company switcher, command search, account and layout preferences. | Groups Overview, Engagements, Evidence, AI&Tools, Guardrails, Administration; company selection narrows dashboard/findings/assets globally. Search includes task-related shortcuts. | All page routes and stores. |
| `web/src/i18n/*`, `web/src/stores/preferences/*`, `web/src/config/*` | Localization, themes, density/sidebar/layout and preferences. | English, Turkish, French, Brazilian Portuguese, Simplified Chinese, Vietnamese; English source is key and fallback, browser matching or saved `artex.locale`, dictionary checked for placeholder parity. Preferences persist client-side. | Six registered locales and static export. |
| `db/target_gate_posture.go`, `server/target_gate_posture.go`, `web/src/app/(main)/_components/target-gate-posture-banner.tsx` | Warns in the global shell about unfinished ungated and Turbo tasks. | Counts committed DB state: unfinished nonterminal only; explicit opt-out is a subset of ungated; Turbo counted independently. Failed/timeout/inconsistent reads render unavailable, never a safe-looking zero; 15s refresh plus focus/event update; other network controls still apply. | Global target posture banner and links to Tasks. |
| `web/src/lib/api.ts`, `web/src/lib/api-fetch.ts`, `web/src/lib/sse.ts`, `web/src/lib/auth.ts` | JWT API access, normalized errors, SSE and logout behavior. | Bearer header on API/SSE; no payload in URL beyond selection/query metadata; 401 handling and cookie only for Next route indicator, not backend session. | Every web page. |
| `web/src/lib/navigation.ts`, `web/src/hooks/use-record-history.ts` | Back/forward restorable UI selection without storing sensitive payloads in URL/storage. | Only explicit navigation pushes history; rendering/polling never does; selected exchange/command/record, `c`, `tab`, `path`, `view` retained; max100 visited record payloads in memory, reload requires record present in loaded list. | Traffic, findings, chat, tasks, workspace. |
| `web/src/components/transcript.tsx`, `web/src/components/approval-execution-focus.tsx` | Activity display and approval-to-exact-execution navigation. | Coalesced text/thinking/tool usage/error/approval cards; approval focus can find execution before approval time and open corresponding task/conversation. | Chat and task sessions, approval records. |
| `web/src/components/exploration-graph.tsx` | Interactive lineage and digest-aware graph canvas. | Longest-path layering with cycle-safe DFS+barycenter, preserves dragged positions across polling; active digest folds members and rewires/dedups edges, covers edges structural and hidden; detail drawer can open original folded nodes. | Task graph, finding lineage, React Flow. |
| `web/src/components/side-question-workspace.tsx`, `sidequestion/*` | Side Q&A history UI and independent model context service. | `/btw`, desktop resizable sidebar/mobile drawer, streaming follow-up/stop/clear; one running/parent and4 global,120s; no tool execution or main failover; snapshot actual provider/messages deep copied; no auto replay on restart. | `side_question_sessions/requests`, provider and SSE. |
| `web/src/components/approval-records.tsx` | Global/task approval listing, filtering, history and batch decisions. | Pending/history filters, expandable exact tool/risk/context, allow/deny/batch, locate originating run, failed batch item reporting; revision guards decisions. | Approvals page and task Interception tab. |
| `web/src/components/agent-editor.tsx` | Full built-in/custom agent configuration editor. | Prompt view/edit/diff/version rollback, turns/run seconds/model, interactive shell, wrapup/timeout-wrapup text/turns, MCP/skill visibility, tool binding, trigger schedules and finding triggers. | Agents list/detail, chat agent selection. |
| **Operational scripts and packaging support** ||||
| `build.sh`, `dev.sh`, `start.sh`, `start.bat`, `install.sh`, `update.sh`, `reset-password.sh` | Build/dev/start/install/update/recovery entry points. | Build static frontend then `embedui`, cross-target flags and zip packaging; development backend+frontend+traffic proxy separately. `start.sh` supervises/relaunches and forwards termination. Installer supports Docker/local with preflight and Podman socket warning. | Operator CLI and release assets. |
| `scripts/verify.sh`, `scripts/backup.sh`, `scripts/rotate-secrets.sh`, `scripts/rotate-secrets main in cmd/artex` | CI reproduction, backups and atomic key rotation. | Backup Postgres with optional data and retention; rotate reads old/new key, reseals every registered secret in one DB transaction and bumps password version before atomic key replacement; keys0600 dirs0700 and fsync. | `docs/OPS.md`, recovery workflows. |
| `scripts/assessment_waf_check.py`, `scripts/posture_check.py`, `scripts/xbow_bench.py`, `scripts/benchmark/*` | Offline WAF/run-record correlation and benchmark harnesses. | WAF/run-record correlation requires source+scope+time+activity; no authorization inference from UA alone. XBOW/bench use controlled benchmark configuration, not core runtime. | `docs/scanner-user-agent.md`, `docs/XBOW_BENCHMARK.md`. |
| `skills/*/SKILL.md` (14 directories) | Bundled security methodology loaded by `Skill` based on agent visibility. | Names: `api-recon`, `api-security`, `bbot-recon`, `codeaudit`, `edr-bypass-re`, `finding-evidence`, `ghidra`, `gsc-sast`, `nuclei-scan`, `patch-diff`, `playwright-cli`, `rea`, `scopesentry`, `third-party-code-review`. Content includes phase gates, offline ingestion, proof discipline and dynamic MCP binding declarations. | `ARTEX_SKILL_DIR`, DB skill usage/visibility, optional MCP unlock. |
| `wordlists/*` | Curated offline ffuf lists and opt-in hash-pinned community downloads. | `common`391, `api`964, `subdomains`453, `params`949=2,757 curated entries. Community merges preserve case and first occurrence, verify pinned hashes and stage atomically; not shipped by default. | `/opt/wordlists` image, local `./wordlists`, discovery skill. |

<!-- SUBSYSTEM-TABLE-END -->

### Verified subsystem count

The table contains **142 subsystem rows**. Category-heading rows are not included in that count.

## 3. End-user capability checklist by UI/domain

This section is a capability checklist, not a list of planned features. It includes what an operator can actually reach through source-backed pages, APIs, engines and bundles.

### 3.1 Authentication, setup, and general console

- [ ] First-run `/setup` requires the one-time setup token printed to server stderr, creates a password (minimum 12 characters) and signs in; unavailable status fails closed instead of offering password overwrite.
- [ ] `/login` presents the authorized-testing terms and requires scrolling/accepting before password login. Root `/` redirects to Tasks.
- [ ] Change password/logout from user menu, global search, company selector, layout/sidebar preferences and theme presets, six-language UI localization.
- [ ] Public health/readiness endpoints; source build shows version and revision.

**Pages:** `/setup`, `/login`, `/`, shared shell in `web/src/app/(main)/_components/`.

### 3.2 Dashboard and activity observability

- [ ] Live stats: running/paused/completed tasks, assets by type, findings by severity, running workers, pending approvals, total tokens.
- [ ] LLM daily input/output/cache-read/cost graph, token cards, live session and newest activity.
- [ ] Asset graph distribution, HTTP status distribution, task-duration bar ranking, task progress from `getAssetCoverage`, recent findings and approval queue.

**Page/code:** `web/src/app/(main)/dashboard/page.tsx`, `server/stats.go`, `db/llm_usage.go`.

### 3.3 Chat and independent side questions

- [ ] Select `Auto`, `pentest`, `reporter` or custom enabled agent; create, pin/rename/delete conversations (including batch select), resume with distinct histories, avoid draft agent fallback traps.
- [ ] Send messages with attachment (≤20MiB/image), token/latency/streaming and stop controls; latest `TodoWrite` popover, activity details, approval focus, enter vs Ctrl/Cmd+Enter preference.
- [ ] `/btw question` side panel with immutable snapshot, streaming answer, follow-up, stop, clear and independent usage/history; older history compressed and no automatic replay after restart.

**Pages/code:** `/chat`, `agent/chat.go`, `server/chat*.go`, `sidequestion/*`.

### 3.4 Task creation, list, templates, categories, and archives

- [ ] Create task from description/goal, target-gate toggle, inherited related task, one/all/continuing company scope, LLM profile chain, coverage enabled/mode/profile, and initial credentials.
- [ ] Worker count/concurrency setting, choose/save/update/use task templates, assign categories and per-task interception/scope rules.
- [ ] Auto-start/pause/resume/retry, star/pin, edit metadata, bulk category, drag categories, filters/sort/pagination/delete with related-data options.
- [ ] Save task package archives; archive/restore/delete locally or S3; inspect manifest/content and error states without silently restarting work.
- [ ] Read task outcome/cost and prior-evidence lesson APIs and the evidence-backed missing-skill backlog; these are measurement surfaces, not automatic self-modification.

**Pages/code:** `/function/tasks` and create/edit dialogs; `server/tasks.go`, `server/task_templates.go`, `server/task_archives*.go`.

### 3.5 Task detail (11 tabs)

- [ ] **Sessions:** main/planner/worker lanes, inherited/scheduled/running intents, pause/stop/delete worker, send/steer/pin, paged history+SSE, approvals, token usage and per-session artifacts.
- [ ] **Overview:** task counts, engine/workers, cost/cache, constraints/goals edit or reset, per-goal met/proof status, scope add/remove/network approval, per-task deny/allow rules, egress allowlist/recent denials, coverage frontier waiver/timeouts/heartbeat/LLM chain/lessons.
- [ ] **Exploration graph:** pan/zoom/filter/drag lineage, digest nodes, original-node detail.
- [ ] **Broadcast:** paginated/filterable chronological fact/intent/finding/goal/hint/digest feed with pause/resume and edge-chain expansion.
- [ ] **Findings:** severity/status/assets/evidence counts, sort, expansion, read-only inherited badge and source-task return.
- [ ] **Retests:** select task finding, start independent retest with notes, poll run, see status/verdict/evidence/history.
- [ ] **Test assets:** all six types with DSL, add/delete task links (global asset/traffic retained), scope provenance.
- [ ] **Credentials:** declare/delete account and optional password/notes; agent-generated records remain masked.
- [ ] **Asset coverage:** interactive company/domain/IP/service/app/endpoint graph, coverage state, fold/show more and detail sheets.
- [ ] **Interception approval:** task-filtered pending/history and single/batch decisions.
- [ ] **Report:** task Markdown with summary/findings/proof quality/coverage gaps and copy action.

**Pages/code:** `web/src/app/(main)/function/tasks/detail/page.tsx` and `_tabs/*`.

### 3.6 Findings, triage, evidence, and verification

- [ ] Flat/by-task views, search severity/status/report state/PoE/verification/task/company, sorting and exact-full-filter statistics.
- [ ] Cross-page select for bulk status, start retest, export current selection/filter/all in `md`, `md-zip`, `json`, `csv`; external verify command for received zip.
- [ ] Detail shows evidence text, class, name, severity, status, verification state/note, traffic count, confidence rationale and counterevidence; separate lineage tab.
- [ ] Edit severity/status/report state; open full report with versioning; inherited source finding remains read-only.
- [ ] Bind/unbind/reorder many traffic snapshots, roles and notes; view immutable raw evidence and limitations.

**Pages/code:** `/function/findings`, `/function/findings/detail`, `server/finding*.go`, `evidence/*`.

### 3.7 Assets, companies, sync, and workspace

- [ ] Companies plus six asset tabs with selected company and type, DSL search/create/delete, pagination, attribute details, external service links.
- [ ] Edit company scopes via domain/CIDR/ICP/keyword grammar, attribution reasons and recompute attribution; understand imported ScopeSentry scope does not grant egress.
- [ ] ScopeSentry connection/test/status, list/search projects or tasks, dimension/type selection, create companies option, bounded sync results/warnings/errors.
- [ ] Workspace tree operations: new folder/upload/create/edit/delete/download, breadcrumbs/history, text/image/tail preview and size-safe downloads.

**Pages/code:** `/function/assets`, `/function/sync`, `/function/workspace`, `server/assets.go`, `server/sync_scopesentry.go`, `server/fs.go`.

### 3.8 Traffic, browser, execution, and provider records

- [ ] Chrome `ARTEX Traffic Capture` extension: configure server URL/token, record the active tab through the debugger, flush batches, view ingest/queue/failure state, then inspect the resulting evidence in Traffic.
- [ ] HTTP traffic filters (host/method/status/path/body/rewrite flag/time), sort/page, delete host/all, request/response and rewritten provenance inspection, selected-record history.
- [ ] Multi-select and bind records to finding; replay edited request and optionally apply rewrites; import/export HAR with explicit truncation; WebSocket/SSE directional message viewer.
- [ ] Tamper hook create/edit/version/rollback/dry run; raw HTTP body sensitive-rewrite safeguards.
- [ ] Shared browser live view, navigate/back/forward/reload, tabs, operator input takeover and hand back to agent.
- [ ] Tool execution filters (task/tool/query), aggregate call/token usage, exact raw input/output/error inspector.
- [ ] LLM Recording enable toggle, task/model/session filters, request/response/system/body viewer, token/cache/cost/latency and per-task deletion.

**Pages/code:** `/function/traffic`, `/function/browser`, `/function/commands`, `/function/llm-records`.

### 3.9 LLM, agents, skills, tools, and MCP

- [ ] Multiple LLM profiles, save/default/delete/reorder priority, endpoint proxy/key, model discovery/filter, connection test including real tool/thinking probes.
- [ ] Configure all five formats, reasoning on/off/effort, stream/non-stream, real context window, max output and Chat Completions token field, session/cache affinity options with safe preview.
- [ ] Pool member ordering/health/retry/circuit-breaker recovery, per-agent/task profile bindings, global retry policies.
- [ ] Create/edit/delete custom agents and edit built-ins: prompt/diff/rollback, model, turn/time budgets, wrapup wording, interactive shell, skills/MCP/tools and triggers.
- [ ] File-tree skill manager and ZIP import (create/read/write/mkdir/upload/delete), skill-missing recommendations, per-agent binding and prompt use.
- [ ] Catalog built-in tools with source badges, enable/bind agents, edit descriptions/parameter defaults, restore defaults; custom shell/command/script/HTTP tools with test dialogs.
- [ ] Configure HTTP/SSE/stdio MCP, credentials/Host/TLS-insecure/timeout, refresh discovery/tools, visibility, enable/delete; administrator sandbox profiles for task stdio.

**Pages/code:** `/system/llm`, `/system/agents`, `/system/agents/detail`, `/system/skills`, `/system/tools`, `/system/mcp`.

### 3.10 Guardrails and approvals

- [ ] Create/edit/toggle/prioritize interception rules with tool scope (including general tools), allow/deny/ask, exact text and compound-argv matching; optional timeout behavior and forced apply.
- [ ] Configure optional independent judge with threshold/day spend charts, recovery/fallback behavior and live config test.
- [ ] Asset allow/block rules across exact/suffix/fuzzy domain/IP/URL and CIDR, global and per-task scopes.
- [ ] Pending/history approvals with full call/risk/provenance, revision-guarded allow/deny/batch and source navigation; target approvals generate revocable address pins.
- [ ] Per-task Turbo for automatic eligible approvals with human-only carve-outs.
- [ ] Global target-posture banner counts unfinished ungated tasks, explicit opt-outs and independent Turbo tasks; unavailable data is shown as unknown rather than safe.

**Pages/code:** `/system/intercept`, `/system/intercept/assets`, `/system/intercept/approvals`, task Overview/Interception tabs; `intercept/*`, `guard/*`.

### 3.11 Notifications, chat bot, proxy, settings, and logs

- [ ] Eight outbound channels (DingTalk, Feishu, WeCom, Webhook, Telegram, Email, Slack, Teams), add/edit/test/delete, secrets masked, severity/task/status filters, rate/digest/render limits and delivery history with retry state.
- [ ] Inbound Telegram bot token/base URL/test/live status, allow chat/user IDs, optional answer excerpt; task selection/control and remote approval buttons.
- [ ] Global HTTP/HTTPS/SOCKS5 proxy or encrypted-proxy-pool entry activation/check/edit; manually changing proxy deactivates pool.
- [ ] Settings: traffic capture, automatic binding, planner/worker injection, noa, Python, workers, traffic retention/prune, web search backend/key/proxy/test, global proxy, noise profile, DNSLog, triage endpoint/threshold, SSRF verification target and chat send shortcut.
- [ ] Persisted log history + live SSE tail with level/tag/full-text filters, pause, load older and clear view (not DB delete).

**Pages/code:** `/system/notify`, `/system/chat-bridge`, `/system/settings`, `/system/logs`.

## 4. Security, approval, evidence, and budget invariants

### 4.1 Trust and scope model

1. **Human/task identity outranks model text.** Target/fact/tool output is data. It cannot approve itself, create operator identity, change a task ID, widen scope, or disable audit. This is explicit in `agent/untrusted_prompt.go` and `agent/assembly.go`.
2. **Three similar but distinct authorizations must not be collapsed:**
   - target-gate approval (`TargetPin`) lets declared gated tool calls proceed;
   - operator-approved task/company scope (`task_scope.approved_by_operator`, approved snapshots and supported task allow rules) controls required-worker egress;
   - an allow rule for an operation is not permission for every operation on that target, and target approval alone does not widen task egress. See `docs/SANDBOX.md` and `intercept/target_gate.go`.
3. **Deny before allow and final-dial checks.** Block rules run at pre-resolution and again against actual resolved addresses; dial pins re-resolve/compare rather than trusting a URL-only decision. Every redirect is a new gate decision. Name-only proxy validation never becomes a direct TCP guarantee.
4. **Scope contraction is not universally instant.** `network_access` refresh affects subsequent commands/dials, not an already-open tunnel; pause/delete is needed for immediate revocation. Required runner networking and enforcement is stronger for worker connections than claims of complete coverage for every browser subresource, remote MCP server, or target-induced second hop.
5. **Declared-target limitation:** `ExtractTargets` intentionally does not find every possible concealed connection. It cannot prove that arbitrary code never performs undeclared network operations; the mandatory proxy is the enforcement layer for worker traffic. `docs/runtime-script-targets.md` describes when static command scanning is bypassed because proxy scope, not text, is authoritative.
6. **Asset ingestion:** `insert_assets` rechecks block rules and task allow-list when configured. BBOT `scope_distance` is scanner-supplied trust, not an independent ARTEX scope verification; use task allow-list or inspect `output.json`. See `SECURITY.md` lines 38–44.

### 4.2 Approval and execution controls

- **Rules:** allow/deny/ask highest priority first; global plus task rules; exact tool text and compound argv parsing. Compound evaluation has three nesting levels, eight wrapper-candidate cap and 10,000-step bound. Dynamic/unknown forms can match “possible” to avoid a false allow; they are not an automatic bypass.
- **Always allow:** only one simple Bash command, exact code-derived prefix, no redirection/pipeline/expansion/compound command. A code-owned denylist rejects interpreters/launchers/package managers/orchestration/scanners/destructive commands even if an operator attempts persistent allow.
- **Persistent mutations:** creating/updating skills, custom tools or MCP always needs human built-in approval, ignoring user allow and Turbo. No API/agent self-approval path exists.
- **Judge:** optional independent model fallback only after deterministic rules; required+pass+caution labels structured. Citation of assistant prose/thinking is not permission; `require` caveat trends to caution/denial. A failure is recorded, never turned into evidence of user approval.
- **Turbo:** automatically commits only eligible pending requests, atomically guarded against mode switch; never `human_only`, conversation/no-task, persistent mutations, or requests with a higher-priority possible deny.
- **Decision integrity:** pending requests single-use and revision guarded. Approval records include actor/source/rule/config digest/tool input/risk/target and exact execution link. Never blindly retry after denial; late decision does not reopen execution.
- **Risk:** deterministic informational score, not authorization verdict: shell base10 and additive signals (destructive60, privilege/secrets/exfil40, reverse shell60, scanners30), file base30+40 sensitive, unknown≥30.
- **Stateful target guard:** default on; completed GET/HEAD baseline required before mutating HTTP; one writer lease per task/host, wait and stale recovery; this does not replace scope approval.

### 4.3 Required sandbox and secret boundaries

- `ARTEX_SANDBOX=required` default. The panel performs LLM reasoning and DB-only tools; unprivileged workers execute real tools. One worker per **task**, not per agent/run, so agents within a task share its workspace and process fate.
- Only `artex-runner` sees the container engine socket and requires its bearer token, including health. Panel and worker do not mount it. Required mode never silently falls back to panel execution. Explicit `off` is degraded local execution.
- Worker uid/gid10001, read-only rootfs, all capabilities dropped, no-new-privileges, 512 PIDs/2 GiB/2 CPUs, bounded noexec tmpfs, only internal per-task network, workspace plus safe RO extra binds. Proxy supplies HTTP CONNECT and SOCKS5 and final scope/IP enforcement.
- Scope denies management overlay, metadata and runner control-plane ranges even where an allowlist would otherwise match. Explicit CIDR grants may open some private target addresses, but never the universal never-list, management networks or control-plane subnets.
- Required worker raw networking is intentionally restricted: the custom `artex-nmap` uses SOCKS TCP connect and labels everything else inconclusive; raw SYN/UDP/ICMP/OS scan modes are refused. SOCKS/raw/transparent capture listeners are separate opt-ins and default off.
- **Secret storage:** AES-256-GCM with random nonce and AAD `<table>.<column>` or `settings.<key>`. LLM keys/proxies/custom headers, MCP env, task passwords, notification/chat config, user tool exec, evidence request/response headers, rewrite/tamper content and proxy addresses are sealed. Wrong key is error, never ciphertext fallback.
- `keys/secret.key` (or `ARTEX_SECRET_KEY`) and `jwt.key` directories are 0700/files0600 and outside workspace. Rotation transaction reseals all registered columns and session state before atomic replacement. Losing the key loses stored secrets; DB backup alone is insufficient.
- **MITM:** CA private files are created no-follow/exclusive, host cert cache bounded. Extension/server caps bound body ingestion. Captured evidence headers are encrypted at rest and sensitive rewrite fields masked in trace/export paths.
- `runAsFileToolIdentity` and startup self-test stop local root from exposing keys/config to agents; `SealProcessEnv` scrubs sensitive environment inherited by spawned external tools.

### 4.4 Budgets, rate limits, resource bounds

| Control | Exact contract at this commit | Main source |
| --- | --- | --- |
| Hierarchical token/turn budget | Off by default. Task→intent→planner; min with parent remainder; reserve 5% (20k tokens/2 turns floor); 50k/10 worker, 10k/2 planner estimates; forced wrap-up max4 turns. | `agent/budget.go`, `.env.example` |
| Wall clock | Worker default1800s unless configured; task deadlines propagate; final low-time focus; seed default20% or180s if no budget. | `agent/taskclock.go`, `agent/worker.go` |
| Token accounting | One turn per `llm_usage` call, input+output; cache usage is included in input buckets, never double-add; restore lifetime spend from DB. | `llmrec/llmrec.go`, `server/engine_budget.go` |
| Noise governor | `off` strict passthrough; quiet2RPS/1 host conc/8 global, balanced5/2/16, aggressive20/4/32; bounded jitter≤250ms, bodiless retry only, 429/503 Retry-After capped; per-task GET coalescing/TTL with namespace+headers and≤2MiB share. | `egress/egress.go` |
| Browser/DNS/OAST | DNSLog1h memory-only handles,16 per owner/128 globally; no public fallback or background poll. Side questions one per parent, four process-wide,120s. | `server/dnslog.go`, `sidequestion/README.md` |
| Sandbox execution | Per-stream stdout/stderr≤1MiB, timeout default10min/max1h; worker 512 PIDs,2GiB,2 CPUs and process cleanup. | `sandbox/types.go`, `sandbox/docker.go` |
| Ingestion/files | BBOT lines64KiB; scanner file256MiB,50k records; Ghidra upload512MiB, response8MiB; tool output spill instead of unbounded prompt; attachments20MiB. | `agent/bbot_ingest_tool.go`, `agent/scan_ingest_tool.go`, `ghidra/client.go`, `agent/spill.go`, `server/chat.go` |
| HAR/rewrites | HAR import32MiB/2000 entries; rewrite/tamper body≤1MiB; tamper25ms/hook,100ms/phase,100k steps/4MiB/depth32. | `docs/traffic-har.md`, `docs/traffic-tamper-hooks.md` |
| LLM provider chain | Failover only before output; context-insufficient members skipped; equal-rank rotation; circuit-breaker cooldown1m/5m/30m. | `llmpool/*` |
| Approval waits/risk | Default target wait bound300s unless configured; target max5 new hosts/call; stateful wait max300s; pending decisions single-use. | `intercept/intercept.go`, `intercept/stateful_guard.go` |

### 4.5 Evidence and reporting invariants

- A fact and a confirmed finding are different. Facts can record negative results, capabilities, hypotheses and gate constants with provenance; only reproducible in-scope measured-impact issues become findings.
- `report_finding` saves atomically with `findings` and anchors. Initial and subsequent binding validates real, complete traffic and rejects all refs on one failure.
- Bound snapshots remain usable after hot traffic retention/deletion, with exact bytes, metadata and rewrite provenance. HTTP goal proof requires a server-verified binding whose host matches a finding asset. Non-HTTP proof needs observed `tool_output` backed by a recorded tool result or verbatim operator input. No `target_response`-only or third-party-intel shortcut.
- PoE0–4 verification is independent of triage. L3 requires extracted data; report quotes must be exact normalized lines from bound proof/verification response. Lack of proof is honestly unverified, not silently upgraded.
- Replay is operator-only. Tamper hooks and rewrite rules are fail-open conveniences, **not security controls**; `identity_diff` cannot itself prove BOLA, and matching 200s do not prove unauthorized access.
- Task status `completed` does not alone establish success/proof: met goals, accepted/remaining coverage gaps and budget/timeout reason are distinct.

## 5. Exact agent tool names

### 5.1 Counting rules

The **84** below are unique names of statically constructed in-process tools found in `agent/tools*.go`, other `agent/*tool*.go`, `server/orchestration.go`, `server/platform_tools.go`, `server/finding_*.go`, `server/dnslog.go`, `server/ask_operator.go` and `traffic/*tool*`. `set_goals` and `set_constraints` have a server wrapper for cross-task selection and a task-local implementation; they are one agent-visible name each. Ghidra remains catalog-seeded but its unconfigured tools are dropped. Interactive shell tools are conditional on their flag. Custom tools and MCP-discovered tools cannot be exhaustively named from source because operators/remote servers define them.

### 5.2 Core exploration and task tools (18)

`graph_overview`, `task_brief`, `get_intent_context`, `node_detail`, `list_facts`, `list_findings`, `expand_digest`, `get_worker_output`, `get_worker_trace`, `search_all_worker_traces`, `list_worker_traces`, `list_goals`, `list_planning_continuations`, `report_planning_wait`, `upsert_hypothesis`, `record_capability`, `steer_work`, `kill_work`.

**Source:** `agent/tools.go`, `agent/task_brief.go`, `agent/intent_context.go`, `agent/tools_digest.go`, `agent/planner_focus.go`, `agent/planner_progress.go`, `agent/hypothesis.go`, `agent/capability.go`.

### 5.3 Asset, goal, scope, finding, coverage, and fact tools (16)

`add_intent`, `prove_goal`, `goal_met`, `set_goals`, `set_constraints`, `add_hint`, `record_fact`, `record_coverage`, `report_finding`, `insert_assets`, `add_company_scope`, `add_task_scope`, `list_untested_assets`, `list_assets`, `list_companies`, `network_access`.

**Source:** `agent/tools.go`, `agent/tools_insert.go`, `agent/coverage_ledger.go`, `agent/network_access.go`.

### 5.4 Credential, knowledge, ingestion, shell, lease, and traffic tools (17)

- Credentials/lease: `save_task_credential`, `list_task_credentials`, `lease_status`, `wait_for_lease`.
- Knowledge: `knowledge_lookup`.
- Ingestion: `ingest_bbot`, `ingest_scan_output`.
- Optional interactive shell: `shell_open`, `shell_send`, `shell_read`, `shell_close`, `shell_list`.
- Traffic/evidence read tools: `traffic_search`, `traffic_get`, `traffic_blob`, `traffic_messages`, `diff_identity`.

**Source:** `agent/tools_creds.go`, `agent/knowledge_tool.go`, `agent/bbot_ingest_tool.go`, `agent/scan_ingest_tool.go`, `agent/sandbox_shell.go`, `agent/tools.go`, `traffic/traffic.go`, `traffic/identity_diff.go`.

### 5.5 Ghidra tools (7)

`ghidra_status`, `ghidra_analyze`, `ghidra_job`, `ghidra_functions`, `ghidra_decompile`, `ghidra_strings`, `ghidra_attack_surface`.

**Source:** `agent/tools_ghidra.go`.

### 5.6 Cross-task and standalone finding tools (16)

- Orchestration (14): `list_tasks`, `list_llm_profiles`, `spawn_task`, `pause_task`, `get_task_graph`, `list_task_findings`, `add_task_hint`, `get_task_worker_trace`, `list_task_worker_traces`, `search_task_worker_traces`, `get_task_node_detail`, `update_finding_report`, `get_finding_traffic`, `bind_finding_traffic`.
- Retest: `get_finding_retest_context`, `record_finding_retest_result`.

**Source:** `server/orchestration.go`, `server/finding_traffic.go`, `server/finding_workflow.go`, `server/finding_retests.go`.

### 5.7 Platform and OAST tools (10)

`mcp_status`, `ask_operator`, `create_skill`, `update_skill_file`, `create_custom_tool`, `update_custom_tool`, `create_mcp`, `update_mcp`, `delete_assets_by_host`, `dnslog`.

**Source:** `server/platform_tools.go`, `server/ask_operator.go`, `server/dnslog.go`.

### 5.8 Norma/framework-facing names (20, conditional)

ARTEX directly uses/configures these in addition to the 84 above; they are **not** counted as ARTEX domain catalog seeds and not every role receives them:

- Norma DefaultTools (10): `Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`, `Bash`, `TodoWrite`, `sleep`.
- Background shell tasks (4): `Monitor`, `TaskOutput`, `TaskStop`, `TaskList`.
- Explicit fetch/search (2): `WebFetch`, `web_search`.
- Skill/deferred MCP (3): `Skill`, `SearchExtraTools`, `ExecuteExtraTool`.
- Optional noa (1): `Compress`.

**Sources:** `agent/filetools.go:21–58`, `agent/session.go:11–19`, `agent/webfetch.go`, `agent/chat.go:227–241`, `agent/deferred.go`, `agent/noa.go`, `intercept/target_extract.go:16–54`, `web/src/app/(main)/system/intercept/page.tsx:80–101`.

### 5.9 Dynamic tool namespaces and user-creatable tools

- MCP names are **`mcp__<server>__<remote-tool>`**, added only after discovery. Examples from `mcphttp/client.go`; names are not fixed by ARTEX.
- `Skill` loads an agent-bound `SKILL.md`. Direct MCP names are listed in deferred block; MCPs named in a skill's `mcps:` front matter remain deferred/locked until the skill is called.
- Custom tools are DB rows named by the operator (`server/customtool.go`). Their `kind` can be `shell`, `command`, `script`, or `http`; unknown dynamic names are runtime policies and are not modified by DB tool-description overrides.
- `mcp__browser__*` names depend on the discovered Playwright MCP server. The source adds scope/injection guards, not a hard-coded tool catalog.

### 5.10 Separate `artex-mcp-server` binary: exact 10 tools

These expose a running ARTEX instance to external MCP clients over JSON-RPC 2.0 stdio and are **not** extra built-ins of agents inside ARTEX:

`artex_health`, `artex_list_tasks`, `artex_get_task`, `artex_create_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`, `artex_start_finding_retest`.

**Source:** `cmd/artex-mcp-server/main.go:176–251`, `docs/MCP_SERVER.md`. It requires `ARTEX_URL`, recommends `ARTEX_TOKEN`, caps JSON lines at1MiB and HTTP bodies at512KiB, validates positive IDs, refuses redirects and deliberately exposes no approval-decision endpoint.

## 6. Integrations and external services

### 6.1 Standalone LLM provider details

| Provider / integration | Behavior and constraints | Source |
| --- | --- | --- |
| Anthropic-compatible | Native Anthropic Messages protocol through Norma; key or `ARTEX_LLM_API_KEY`; thinking/effort independently optional, native streaming/non-streaming. AWS/Google endpoints are only automatic affinity targets when exact policy table matches. | `agent/provider.go:210–248`, `agent/provider.go:404–484` |
| OpenAI Chat Completions-compatible | `openai`; bearer or `ARTEX_LLM_API_KEY`; custom base/proxy; tool calls via standard function tool_calls. `max_tokens` default with selectable `max_completion_tokens` for newer reasoning models. | `agent/provider.go:75–84`, `agent/provider.go:225–238` |
| OpenAI Responses-compatible | `openai-responses`; response output/function tools, compaction test via same Complete path; distinct from Chat Completions, not a vendor-specific separate UI product. | `agent/provider.go:228–230`, `web/.../system/llm/_state/profile-sheet.reducer.ts` |
| Ollama | Keyless by default, base defaults `http://127.0.0.1:11434/v1`, model required; OpenAI-style endpoint; auth/proxy optional. `FROM_ENV` needs base URL + model when no key. Private endpoint for **model listing** must be explicitly allowlisted when not public. | `agent/provider.go:248–263`, `SECURITY.md` |
| Bedrock gateway | `bedrock-gateway`; bearer+model+custom headers required; HTTPS except loopback; Anthropic Messages↔InvokeModel eventstream and one Chat Completions fallback on rejection; no host redirect and no arbitrary custom auth fields. | `agent/bedrock_gateway.go` |
| Env-only fallback | `ARTEX_LLM_PROVIDER=anthropic|openai|ollama|bedrock-gateway` (Responses is DB/UI profile), model/key/base/proxy. If no usable provider, panels run but exploration remains idle until DB config added. | `agent/provider.go:210–279`, `docs/OPS.md` |
| Pool/failover | Active head then priorities, equal-rank rotation, context-fit filter, whole-process circuit breaker persisted in DB. Failed attempt is recorded under its own member. | `llmpool/*`, `server/manager.go` and `server/llmpool.go` |
| Cache/session affinity | Opt-in independent headers/body keys; auto only exact HTTPS host+path+format. Recognized TokenHub/OpenRouter/Fireworks/Huawei MaaS/OpenCode/Ark/OpenAI entries; unknown endpoints get no automatic routing hints. | `llmpolicy/policy.go:80–136`, `docs/maas-cache-affinity.md` |
| Raw recording | Usage and optional raw request/response bodies record every call incl. `Complete`; context sizing is separate and default-on with no content bodies. | `llmrec/*`, `docs/context-telemetry.md` |

#### Automatic endpoint policy table at this commit

- `tokenhub.tencentmaas.com` `/v1`, OpenAI: `X-Session-ID`, body cache key and TokenHub recovery eligible.
- `openrouter.ai` `/api`, OpenAI/Responses/Anthropic: `x-session-id`.
- `api.fireworks.ai` `/inference/v1`, OpenAI: `x-session-affinity`.
- `api.modelarts-maas.com`, `api-ap-southeast-1.modelarts-maas.com`: Huawei MaaS `X-Session-ID` for OpenAI/Anthropic.
- `opencode.ai` `/inference/openai`, `/inference/go/openai` (OpenAI/Responses) and `/inference/anthropic`, `/inference/go/anthropic` (Anthropic): `x-opencode-session`.
- `ark.cn-beijing.volces.com` `/api/v3`, OpenAI/Responses: `prompt_cache_key` only.
- `api.openai.com` `/v1`: recognized for diagnostics, no automatic hints.

All require exact host match, HTTPS, default/no custom port and path segment compatibility.

### 6.2 Search, notifications, bot, and OAST

- **Search (`web_search`):** DuckDuckGo HTML, Brave, Tavily, Keenable; disabled until enabled in Settings. Brave/Tavily/Keenable keys encrypted; optional search proxy; test uses real bounded request and status diagnostics. DuckDuckGo and Brave errors fall back to DuckDuckGo POST; not an unguarded arbitrary fetcher. Source: `agent/worker.go` (`WebSearchOpts`), `agent/provider.go`, `server/manager.go`, `server/server_mgmt.go`, Settings page.
- **DingTalk/Feishu/WeCom:** bot webhooks with platform signature algorithms and whole-item size-aware packing.
- **Slack/Teams/Telegram:** incoming webhook/Workflows adaptive card/Bot API respectively, HTML/text escaping and destination-aware secret storage.
- **SMTP:** implicit TLS/STARTTLS, refusal to expose credentials plaintext and internal IP protection.
- **Generic webhook:** method, headers and Go-template JSON with safe serialization.
- **Inbound Telegram bot:** distinct from outbound Telegram notifications. Long-poll no listener, chat+user allowlists, selected task state, control commands and approval callbacks.
- **DNSLog/OAST:** operator-configured Interactsh-compatible service only; agents cannot select public interactsh defaults. `create` registers RSA/AES correlation secrets; `poll` decrypts and masks bounded events; empty poll is not negative proof.

### 6.3 Analysis and asset integrations

- **ScopeSentry:** HTTP MCP with X-API-Key, direct backend batch asset sync plus the `scopesentry` optional MCP/skill with 16 documented calls: `list_projects`, `list_projects_data`, `get_project`, `create_project`, `list_tasks`, `get_task`, `list_scan_templates`, `get_scan_template`, `list_plugin_modules`, `list_plugins`, `create_scan_template`, `create_scan_task`, `list_assets`, `count_assets`, `get_asset_detail`, `add_asset_tag`, `list_nodes`. Backend sync calls only `list_projects_data`, `list_tasks`, `get_project`, `list_assets` as needed.
- **Ghidra:** self-hosted `ghidra-headless-rest`, optional Compose overlay internal only and digest-pinned image; static only. Seven built-in tools listed in §5.5.
- **REA:** optional task-scoped stdio MCP example, `rea-agents`6.8.0/JDK21/JADX, administrator-built image. `open_binary`, `search_strings`, `list_strings`, `search_procedures`, `close_binary` and managed/native graph calls are documented in `skills/rea/SKILL.md`; full names are discovered dynamically.
- **GSC:** optional remote MCP for SAST/SCA/secrets with `scan_repo`, `scan_diff`, `list_findings`, `verify_finding`, `get_finding`, `list_detectors`, plus batch fix/PoC/doctor functions described in `skills/gsc-sast/SKILL.md`. Verification uses bubblewrap and static findings require confirmation.
- **Playwright/browser MCP:** preinstalled `@playwright/mcp`0.0.86, CLI0.1.25, Playwright1.65.1 and Chromium in panel image; `playwright-cli` supports navigation, refs/locators, snapshots, tabs, storage, network mocking, tracing/video. Shared live browser is separately gated and lease-controlled.
- **Enrich:** `projectdiscovery/dnsx` + native HTTP; explicit resolvers only, never an implied public safe resolver.
- **S3 archives:** AWS/S3 compatible storage, static or ambient role credentials, path-style optional, SSE-KMS/S3 mandatory, upload/download verification and remote deletion journal.
- **Knowledge data:** committed MITRE ATT&CK STIX, OWASP WSTG and MITRE CWE derived entries; regeneration script fetches networks only at maintenance, runtime lookup offline.
- **Release check:** optional GitHub `releases/latest`, no other phone-home. Unset makes no update request.

### 6.4 Go/frontend/runtime dependencies that shape behavior

- Go module path remains `github.com/Autumn-27/artex`, Go **1.26.11**, CGO-free build. Norma requirement `github.com/Autumn-27/norma v0.4.11` replaced with **`github.com/BaaRai/Norma v0.4.13`** (`go.mod`).
- `go-mitmproxy`, `pgx`, `modernc.org/sqlite`, `gorilla/websocket`, `jwt/v5`, `mvdan.cc/sh/v3` for Bash AST, `aws-sdk-go-v2` for S3/Bedrock eventstream, `dnsx`.
- UI Next16.4.6/React19.2.7, React Query, Zustand, Tailwind, Radix/Base UI, React Flow/G6, Recharts and Biome; static export embedded by Go, not a separately required production Node server.

## 7. Core behavior versus packaging/deployment

### 7.1 Runtime processes and storage are not one trust domain

| Layer | Ships/runs as | Core behavior and state |
| --- | --- | --- |
| **Panel (`artex`)** | Go process with optional embedded Next static UI | Owns DB credentials, keys, agents, APIs, native HTTP clients, DB-only tools and LLM recorder. Never sees Docker socket in supported Compose. Can run without LLM and runtimes but then agent loops idle. |
| **Runner (`artex-runner`)** | Separate Go process/internal service :8789 | Only engine-socket holder; bearer-auth Docker/container lifecycle API. Recovery by Docker labels. |
| **Worker per task** | `artex-worker:local`, created on demand | Executes Bash/MCP/tmux/shell tools under uid10001 and isolation; contains limited offline command suite and `artex-nmap`/ffuf/exec wrapper. Task workspace persists across worker recreation. |
| **Egress proxy per task** | `artex-egress-proxy:local` | Scope/deny/dial enforcement, egress JSONL audit and optional capture chain to panel. |
| **PostgreSQL 16** | Required for normal runtime | Two linked graphs, tasks, providers, agents, approvals, notifications, archive metadata, usage, side questions. Forward-only migrations. |
| **SQLite traffic store** | Under panel data `traffic/_index` | Hot capture index, blobs, raw TCP/UDP, rewrite traces and stream messages. Not the same as PostgreSQL graph. |
| **Filesystem/object storage** | Data/tasks/evidence/spill/NOA; optional S3 cold archives | Workspaces/transcripts/tool spills/evidence content and task archives. Losing DB+keys is distinct from losing archive objects. |
| **Extension/browser/remote MCP** | Operator-installed Chrome debugger, optional remote services | Operator-driven authenticated traffic and separate service endpoints; not required to run core app. |

### 7.2 Supported build and deployment forms

- **Docker Compose (supported default):** Postgres+panel+runner start; worker/egress are `build-only` images instantiated per task and must be explicitly built. Panel publishes `ARTEX_BIND_ADDR:8787` (default loopback) and `127.0.0.1:8788`; runner stays internal on8789. `pgdata`, `data`, `keys` persistence; host skills are mounted for live edit. Sources: `docker-compose.yml`, `INSTALL.md`.
- **Docker Desktop named volumes:** `docker-compose.desktop.yml` avoids host bind semantics that break isolation self-test; back up named volumes rather than assuming host `./data`.
- **Prebuilt GHCR images:** `docker-compose.ghcr.yml` with pinned `ARTEX_IMAGE_TAG`; release publishes panel/runner/worker/proxy multi-arch. Compose config alone never builds or pulls alternate runtime proof.
- **Single controller ZIP/source build:** five controller targets (Linux amd64/arm64, macOS amd64/arm64, Windows amd64) with embedded UI, skills and small wordlists. No Docker daemon or full per-task sandbox qualification is bundled by a ZIP. Required-sandbox tasks need a reachable runner/container environment; source/local can explicitly degrade with `ARTEX_SANDBOX=off`.
- **Development:** backend Go without `embedui` + `next dev` :5173; `dev.sh` orchestrates backend/UI/proxy. Binary build with `-tags embedui` embeds static export. Node is build-time only in supported Docker release.
- **Additional Compose overlays:** `sandbox`, `desktop`, `selinux`, `egress`, `ghidra`, `ghcr`, `bench`. Each modifies deployment/optional services, not graph/finding semantics. Ghidra amd64 image can be emulated on arm64 and is network-internal.
- **Helm/Kubernetes:** `deploy/helm/artex` includes panel/Postgres/runner configuration and Chromium/service hardening assets. Docker is the documented execution backend at this commit; task-scoped stdio MCP explicitly requires Docker and returns an error on Kubernetes, with no panel fallback.
- **Local systemd:** `docs/local-systemd-deployment.md` provides host-service packaging; it does not remove sandbox runner requirements.
- **Release artifacts:** build provenance, CycloneDX SBOM, checksums and multi-arch GHCR images. Anti-supply-chain behavior resides in digest-pinned base images/tools/templates; it is not evidence of audit coverage of every target platform.

### 7.3 Installed/offline tooling versus core implementation

The panel image additionally contains Nmap, Nuclei+>10k pinned templates, HTTPX, Subfinder, Katana, ffuf, Dalfox, SQLMap, BBOT and module deps, Playwright, hydra/hashcat and general networking/Python tooling. The worker image deliberately contains a much smaller suite. These installed programs are real integrations called through Bash and ingestion tools; they are not reimplemented by the Go agent. The source-backed `ingest_scan_output` format support is independent of whether every third-party binary exists in every deployment.

Runtime fetching of nuclei templates, SecLists and MCP dependencies is intentionally avoided: templates/wordlists are bundled and updates must be deliberate. Community wordlist downloads are maintenance actions with hash checks. Optional REA/GSC/Ghidra services require separate operator setup.

### 7.4 Shipped behavior versus design/research notes

- `RSI.md`: only within-task loops and **shadow/candidate lessons** exist. `ARTEX_RSI_LESSONS=shadow|inject` selects and logs prior lessons; no automatic prompt/harness modification, benchmark self-adoption, or self-rewriting loop is implemented.
- `docs/managed-execution-scope-and-audit.md`: Docker baseline is real, but full strict action/provenance/audit coverage and indirect A→B authorization remain open. Do not represent the design acceptance criteria as shipped.
- `docs/bubblewrap-backend-plan.md` and `sandbox-runtime-evaluation.md`: dated alternatives/research, not a second current sandbox backend.
- `docs/traffic-rewrite-rules.md`: rules run and have management APIs/provenance, but the document explicitly says no dedicated rewrite-rule management web UI; tamper hooks do have a Traffic panel UI.
- `/` has only a redirect and `Coming Soon` fallback text; there is no marketing dashboard to reimplement.
- Root `SECURITY.md` includes responsible-use support boundaries, not an authorization grant for acedia users. Any Rust equivalent must preserve actual enforcement and documented limitations rather than only reproducing UI language.

### 7.5 Complete executable command surface

| Command | Operational role at this commit | Key source |
| --- | --- | --- |
| `artex` | Main panel: PostgreSQL, agents, HTTP API, recording proxy, embedded UI, optional secret rotation. Flags `-addr`, `-data`, `-proxy`, `-exec-uid`, `-exec-gid`, `-rotate-secrets`, `-version`. | `cmd/artex/main.go` |
| `artex-runner` | Authenticated internal runner for Docker/Kubernetes backend selection, recovery and per-task Exec/Kill/Delete/MCP lifecycle. | `cmd/artex-runner/main.go`, `sandbox/runner.go` |
| `artex-egress-proxy` | Per-task scoped HTTP CONNECT+SOCKS5 egress process, optional recording-proxy capture chain and direct leg. | `cmd/artex-egress-proxy/main.go`, `sandbox/proxy.go` |
| `artex-exec-wrap` | Worker init/reaper, direct-argv timeout enforcement and `/proc`-verified UID kill without additional capabilities. | `cmd/artex-exec-wrap/main.go`, `main_other.go` |
| `artex-nmap` | Proxy-only TCP connect scanner exposed as worker `nmap`; raw packet modes refused and non-open outcomes marked inconclusive. | `cmd/artex-nmap/main.go` |
| `artex-mcp-bridge` | Task-private stdio MCP↔Unix-socket bridge inside each MCP container; no TCP listener or Docker socket. | `cmd/artex-mcp-bridge/main.go` |
| `artex-mcp-server` | External stdio MCP adapter to ARTEX authenticated HTTP API, exposing the exact ten tools in §5.10. | `cmd/artex-mcp-server/main.go`, `docs/MCP_SERVER.md` |
| `artex-evidence-verify` | Offline findings `md-zip` manifest/body/SHA-256 verification without extraction or network. | `cmd/artex-evidence-verify/main.go`, `evidence/exportverify/verify.go` |
| `artex-archive-check` | Upload/full-readback/download/delete a small unique object against configured S3 without touching task data. | `cmd/artex-archive-check/main.go`, `archivestore/s3.go` |
