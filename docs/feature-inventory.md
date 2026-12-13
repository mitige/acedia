# upstream feature inventory

parity source: `BaaRai/ARTEX@e847595863762a17a5772f5601dc235c467f15b2`. read the [source census](upstream-source-inventory.md) for exact boundaries and the [machine-readable mapping](feature-inventory.json) for test evidence.

of 142 source-backed rows, 23 are `implemented` (u027, u030, u034, u037, u042, u043, u047, u048, u055, u062, u074, u076, u078, u081, u082, u083, u084, u085, u099, u102, u123, u126 and u130), 84 are `in_progress` and 35 are `planned`. every row that is not implemented records what is missing. an existing destination can cover only part of a row or have no behavioral test yet. only observed passing tests that cover the full upstream contract justify `implemented`.

| row | upstream subsystem | acedia code | state |
| --- | --- | --- | --- |
| U001 | `cmd/artex/main.go` | `crates/acedia-cli/src/main.rs` | in_progress |
| U002 | `config/config.go`, `config/task_user_agents.go`, `config.example.json`, `.env.example` | `crates/acedia-cli/src/main.rs` | in_progress |
| U003 | `server/server.go`, `server/routes.go`, `server/perm/perm.go` | `crates/acedia-runtime/src/lib.rs` | in_progress |
| U004 | `server/auth.go`, `db/users.go`, `db/migrations/0029_users.sql` | `crates/acedia-core/src/store.rs` | in_progress |
| U005 | `server/server.go` (CORS and SSE), `server/logsink.go`, `db/logs.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U006 | `server/webui_embed.go`, `server/webui_stub.go`, `server/webui_assets.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U007 | `server/ready.go`, health handling in `server/server.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U008 | `server/manager.go`, `server/sandbox.go` | `crates/acedia-runtime/src/lib.rs` | in_progress |
| U009 | `server/engine.go`, `server/engine_*.go` | `crates/acedia-agent/src/engine.rs` | in_progress |
| U010 | `server/scheduler.go`, `db/intent_schedule.go`, `db/tasks.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U011 | `server/orchestration.go` | `crates/acedia-runtime/src/lib.rs` | in_progress |
| U012 | `db/db.go`, `db/migrate.go`, `db/schema.sql`, `db/migrations/*.sql` | `crates/acedia-core/src/store.rs` | in_progress |
| U013 | `agent/goals.go`, `agent/planner.go`, `agent/worker.go`, `agent/mainagent.go`, `agent/retester.go` | `crates/acedia-agent/src/engine.rs` | in_progress |
| U014 | `agent/prompt.go`, `agent/promptcatalog.go` | `crates/acedia-agent/src/prompts.rs` | in_progress |
| U015 | `server/server.go` (agent/conversation APIs), `server/triggers.go`, `db/triggers.go`, `db/conversation.go` | `crates/acedia-runtime/src/lib.rs` | in_progress |
| U016 | `agent/tools.go`, `agent/tools_insert.go` | `crates/acedia-agent/src/runtime/write.rs` | in_progress |
| U017 | `agent/toolcatalog.go`, `server/server.go` (tool APIs), `db/tools.go` | `crates/acedia-agent/src/tools.rs` | in_progress |
| U018 | `agent/assembly.go`, `server/assembly.go` | `crates/acedia-agent/src/runtime/mod.rs` | in_progress |
| U019 | `agent/deferred.go` | `crates/acedia-agent/src/engine.rs` | in_progress |
| U020 | `server/orchestration.go` (tool section)` | `crates/acedia-runtime/src/lib.rs` | in_progress |
| U021 | `server/platform_tools.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U022 | `server/customtool.go`, `db/tools.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U023 | `agent/session.go`, `agent/capture.go` | `crates/acedia-agent/src/runtime/mod.rs` | in_progress |
| U024 | `agent/compaction.go`, `agent/coldgraph.go`, `db/digest.go` | `crates/acedia-agent/src/compaction.rs` | planned |
| U025 | `agent/noa.go`, `agent/noa_budget.go` | `crates/acedia-agent/src/compaction.rs` | planned |
| U026 | `agent/toolrag.go` | `crates/acedia-agent/src/toolrag.rs` | planned |
| U027 | `agent/data_envelope.go`, `agent/untrusted_boundary.go`, `agent/untrusted_prompt.go` | `crates/acedia-agent/src/envelope.rs` | implemented |
| U028 | `agent/spill.go`, `agent/filetools.go`, `agent/filetools_identity*.go` | `crates/acedia-agent/src/runtime/exec.rs` | in_progress |
| U029 | `agent/sandbox_shell.go` | `crates/acedia-agent/src/runtime/mod.rs` | planned |
| U030 | `agent/failloop.go`, `agent/antipoll.go`, `agent/gate_constant.go` | `crates/acedia-agent/src/loops.rs` | implemented |
| U031 | `agent/budget.go`, `server/engine_budget.go` | `crates/acedia-core/src/model.rs` | in_progress |
| U032 | `agent/taskclock.go`, `server/engine.go` (settlement/endgame)` | `crates/acedia-agent/src/engine.rs` | in_progress |
| U033 | `agent/planner_progress.go`, `agent/planner_focus.go`, `db/planner_progress.go`, `db/planner_focus.go` | `crates/acedia-agent/src/runtime/graph.rs` | in_progress |
| U034 | `agent/coverage.go`, `agent/coverage_ledger.go` | `crates/acedia-core/src/coverage.rs` | implemented |
| U035 | `db/coverage_frontier.go`, `agent/coverage_frontier.go` | `crates/acedia-agent/src/coverage.rs` | in_progress |
| U036 | `agent/discovery_gate.go`, `agent/fact_scope.go`, `agent/fact_input*.go` | `crates/acedia-agent/src/runtime/write.rs` | in_progress |
| U037 | `agent/finding_fingerprint.go`, `agent/triage.go`, `db/finding_dedup_pool.go` | `crates/acedia-agent/src/duplicates.rs` | implemented |
| U038 | `agent/finding_workflow.go`, `server/finding_workflow.go`, `server/finding_traffic.go` | `crates/acedia-agent/src/runtime/bindings.rs` | in_progress |
| U039 | `agent/finding_recorder.go`, `server/finding_traffic.go`, `db/findings.go` | `crates/acedia-agent/src/runtime/write.rs` | in_progress |
| U040 | `agent/tools_creds.go`, `db/task_credentials.go` | `crates/acedia-agent/src/runtime/write.rs` | in_progress |
| U041 | `agent/knowledge_tool.go`, `knowledge/knowledge.go`, `knowledge/data/*` | `crates/acedia-agent/src/engine.rs` | in_progress |
| U042 | `agent/task_brief.go`, `agent/intent_context.go` | `crates/acedia-agent/src/runtime/graph.rs` | implemented |
| U043 | `agent/capability.go`, `agent/hypothesis.go`, `agent/egress_denials.go` | `crates/acedia-core/src/hypothesis.rs` | implemented |
| U044 | `agent/bbot_ingest*.go`, `agent/scan_ingest*.go` | `crates/acedia-agent/src/runtime/ingest.rs` | in_progress |
| U045 | `db/schema.sql` | `crates/acedia-core/src/store.rs` | in_progress |
| U046 | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` | `crates/acedia-core/src/model.rs` | in_progress |
| U047 | `db/asset_dsl.go` | `crates/acedia-core/src/assets_query.rs` | implemented |
| U048 | `db/asset_intercept*.go` | `crates/acedia-core/src/guard.rs` | implemented |
| U049 | `db/exploration.go`, `db/exploration_sources.go` | `crates/acedia-core/src/model.rs` | in_progress |
| U050 | `db/activity_outbox.go`, `server/broadcast.go` | `crates/acedia-core/src/store/activity.rs` | in_progress |
| U051 | `db/findings.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U052 | `db/findings.go`, `db/finding_verification.go`, `report/quality.go` | `crates/acedia-core/src/evidence.rs` | in_progress |
| U053 | `db/finding_traffic.go`, `db/finding_traffic_archive.go`, `db/finding_assets.go` | `crates/acedia-agent/src/runtime/bindings.rs` | in_progress |
| U054 | `evidence/store.go` | `crates/acedia-core/src/evidence/storage.rs` | in_progress |
| U055 | `evidence/exportverify/verify.go`, `cmd/artex-evidence-verify/main.go` | `crates/acedia-evidence-verify/src/lib.rs` | implemented |
| U056 | `db/finding_retests.go`, `server/finding_retests.go`, `agent/retester.go` | `crates/acedia-agent/src/engine.rs` | in_progress |
| U057 | `report/report.go`, `report/findings.go` | `crates/acedia-integrations/src/reports.rs` | in_progress |
| U058 | `traffic/traffic.go`, `traffic/capture.go` | `crates/acedia-net/src/proxy.rs` | in_progress |
| U059 | `traffic/ca.go`, `traffic/cakey_*.go` | `crates/acedia-net/src/ca.rs` | in_progress |
| U060 | `traffic/encoding.go`, `traffic/evidence.go` | `crates/acedia-agent/src/runtime/bindings.rs` | in_progress |
| U061 | `evidence/store.go` (plus `db/finding_traffic*.go`) | `crates/acedia-agent/src/runtime/bindings.rs` | in_progress |
| U062 | `traffic/archive.go` | `crates/acedia-net/src/archive.rs` | implemented |
| U063 | `traffic/replay.go` | `crates/acedia-net/src/traffic.rs` | in_progress |
| U064 | `traffic/rewrite/*`, `traffic/rewrite_flow.go`, `db/traffic_rewrite.go` | `crates/acedia-net/src/rewrite.rs` | in_progress |
| U065 | `traffic/hookvm/*`, `server/traffic_hooks.go`, `db/traffic_tamper_hooks.go` | `crates/acedia-net/src/hooks.rs` | planned |
| U066 | `traffic/external.go`, `server/traffic_ingest.go`, `extension/*` | `crates/acedia-net/src/traffic.rs` | in_progress |
| U067 | `traffic/har.go`, `server/traffic_har.go` | `crates/acedia-net/src/har.rs` | in_progress |
| U068 | `traffic/stream.go` | `crates/acedia-net/src/proxy_stream.rs` | in_progress |
| U069 | `traffic/identity_diff.go` | `crates/acedia-net/src/identity.rs` | in_progress |
| U070 | `traffic/fts_queue.go` | `crates/acedia-agent/src/runtime/traffic.rs` | in_progress |
| U071 | `traffic/socks5.go`, `traffic/raw_tcp.go` | `crates/acedia-net/src/socks5.rs` | in_progress |
| U072 | `traffic/socks5_udp.go`, `traffic/raw_udp.go` | `crates/acedia-net/src/udp.rs` | in_progress |
| U073 | `traffic/transparent*.go` | `crates/acedia-net/src/transparent.rs` | planned |
| U074 | `traffic/pace.go`, `egress/pace.go` | `crates/acedia-net/src/noise.rs` | implemented |
| U075 | `intercept/intercept.go` | `crates/acedia-core/src/guard.rs` | in_progress |
| U076 | `intercept/alwaysallow_denylist.go` | `crates/acedia-core/src/guard.rs` | implemented |
| U077 | `intercept/persistence.go`, `db/intercept_persistence_seed.go` | `crates/acedia-core/src/guard.rs` | in_progress |
| U078 | `intercept/target_extract.go`, `intercept/target.go` | `crates/acedia-core/src/targets.rs` | implemented |
| U079 | `intercept/target_gate.go`, `intercept/target_request.go` | `crates/acedia-core/src/guard.rs` | in_progress |
| U080 | `intercept/target_dial.go`, `intercept/target_redirect.go` | `crates/acedia-net/src/resolver.rs` | in_progress |
| U081 | `guard/guard.go`, `intercept/closed_judge.go`, `intercept/intercept.go` | `crates/acedia-agent/src/runtime/exec.rs` | implemented |
| U082 | `intercept/closed_judge.go`, `intercept/prompt.go`, `intercept/review_context.go` | `crates/acedia-core/src/judge.rs` | implemented |
| U083 | `intercept/risk.go` | `crates/acedia-core/src/risk.rs` | implemented |
| U084 | `intercept/stateful_guard.go` | `crates/acedia-agent/src/runtime/exec.rs` | implemented |
| U085 | `db/turbo.go`, `server/task_control.go` | `crates/acedia-core/src/model.rs` | implemented |
| U086 | `db/intercept_execution.go`, `db/intercept_detail.go`, `db/intercept.go` | `crates/acedia-runtime/src/approvals.rs` | in_progress |
| U087 | `sandbox/types.go`, `sandbox/validate.go`, `sandbox/client.go`, `sandbox/runner.go` | `crates/acedia-net/src/runner.rs` | planned |
| U088 | `sandbox/docker.go`, `sandbox/proxy.go`, `sandbox/policy.go` | `crates/acedia-net/src/access.rs` | in_progress |
| U089 | `sandbox/never.go`, `internal/managementnet/addresses.go` | `crates/acedia-net/src/runner.rs` | planned |
| U090 | `sandbox/extra_binds.go` | `crates/acedia-net/src/runner.rs` | planned |
| U091 | `cmd/artex-exec-wrap/main.go`, `cmd/artex-nmap/main.go` | `crates/acedia-net/src/execwrap.rs` | planned |
| U092 | `agent/filetools_identity*.go`, `server/execpriv*.go`, `server/isolation*.go` | `crates/acedia-agent/src/files.rs` | planned |
| U093 | `agent/sandbox.go`, `agent/webfetch.go`, `server/mcp_sandbox.go` | `crates/acedia-agent/src/runtime/exec.rs` | in_progress |
| U094 | `agent/network_access.go`, `docs/network-access.md` | `crates/acedia-agent/src/runtime/write.rs` | in_progress |
| U095 | `mcphttp/client.go`, `mcphttp/ssrf.go` | `crates/acedia-integrations/src/mcp.rs` | planned |
| U096 | `sandbox/mcp.go`, `sandbox/docker_mcp.go`, `cmd/artex-mcp-bridge/main.go` | `crates/acedia-net/src/runner.rs` | planned |
| U097 | `agent/provider.go` | `crates/acedia-llm/src/transport.rs` | in_progress |
| U098 | `agent/bedrock_gateway.go` | `crates/acedia-llm/src/transport.rs` | in_progress |
| U099 | `llmpool/pool.go`, `llmpool/health.go`, `db/llmhealth.go` | `crates/acedia-llm/src/pool.rs` | implemented |
| U100 | `llmpolicy/policy.go`, `agent/session_affinity.go`, `docs/maas-cache-affinity.md` | `crates/acedia-llm/src/affinity.rs` | planned |
| U101 | `llmrec/llmrec.go`, `llmrec/capture.go` | `crates/acedia-llm/src/pool.rs` | in_progress |
| U102 | `llmrec/context_telemetry.go`, `db/llm_context.go` | `crates/acedia-llm/src/types.rs` | implemented |
| U103 | `agent/session_affinity.go` | `crates/acedia-llm/src/affinity.rs` | planned |
| U104 | `db/config.go`, `db/llmretry.go`, `db/llm_usage.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U105 | `agent/providerstop.go`, `agent/planner_progress.go` | `crates/acedia-llm/src/types.rs` | in_progress |
| U106 | `notify/notify.go`, `notify/channel.go`, `notify/filter.go` | `crates/acedia-integrations/src/notify.rs` | planned |
| U107 | `notify/http.go`, `notify/mask.go` | `crates/acedia-integrations/src/notify.rs` | planned |
| U108 | `notify/dingtalk.go`, `notify/feishu.go`, `notify/wecom.go` | `crates/acedia-integrations/src/notify.rs` | planned |
| U109 | `notify/slack.go`, `notify/teams.go`, `notify/telegram.go` | `crates/acedia-integrations/src/notify.rs` | planned |
| U110 | `notify/email.go` | `crates/acedia-integrations/src/notify.rs` | planned |
| U111 | `notify/webhook.go` | `crates/acedia-integrations/src/notify.rs` | planned |
| U112 | `server/notifier.go`, `server/notify_api.go`, `db/notification*.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U113 | `chatbridge/*`, `server/chatbridge*.go` | `crates/acedia-integrations/src/chatbridge.rs` | planned |
| U114 | `server/dnslog.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U115 | `server/sync_scopesentry.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U116 | `ghidra/client.go`, `agent/tools_ghidra.go` | `crates/acedia-agent/src/runtime/mod.rs` | in_progress |
| U117 | `skills/gsc-sast/SKILL.md`, `skills/rea/SKILL.md`, `sandbox/rea/*`, `Dockerfile.mcp-rea` | `crates/acedia-net/src/runner.rs` | planned |
| U118 | `skills/playwright-cli/SKILL.md`, `server/sharedbrowser*.go`, `db/browser_mcp.go` | `crates/acedia-integrations/src/skills.rs` | in_progress |
| U119 | `archivestore/s3.go`, `server/task_archive_remote.go` | `crates/acedia-integrations/src/archives.rs` | planned |
| U120 | `server/task_archives*.go`, `db/task_archives*.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U121 | `server/update_check.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U122 | `enrich/enrich.go` | `crates/acedia-integrations/src/enrich.rs` | planned |
| U123 | `internal/testnet/testnet.go` | `crates/acedia-net/tests/local_lab.rs` | implemented |
| U124 | `hardening/*`, `egress-guard/*` | `crates/acedia-core/src/guard.rs` | in_progress |
| U125 | `server/ssrf_verification.go` | `crates/acedia-runtime/src/lib.rs` | planned |
| U126 | `db/cors_verification.go` | `crates/acedia-core/src/cors.rs` | implemented |
| U127 | `server/task_outcome.go`, `db/task_outcome.go`, `db/lessons.go`, `db/skill_gaps.go`, `server/skill_gaps.go` | `crates/acedia-core/src/store.rs` | in_progress |
| U128 | `web/src/navigation/sidebar/sidebar-items.ts`, `web/src/app/(main)/_components/sidebar/*` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U129 | `web/src/i18n/*`, `web/src/stores/preferences/*`, `web/src/config/*` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U130 | `db/target_gate_posture.go`, `server/target_gate_posture.go`, `web/src/components/side-question-workspace.tsx` | `crates/acedia-core/src/model.rs` | implemented |
| U131 | `web/src/lib/api.ts`, `web/src/lib/api-fetch.ts`, `web/src/lib/sse.ts`, `web/src/lib/auth.ts` | `crates/acedia-ui/src/host.rs` | in_progress |
| U132 | `web/src/lib/navigation.ts`, `web/src/hooks/use-record-history.ts` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U133 | `web/src/components/transcript.tsx`, `web/src/components/approval-execution-focus.tsx` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U134 | `web/src/components/exploration-graph.tsx` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U135 | `web/src/components/side-question-workspace.tsx`, `sidequestion/*` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U136 | `web/src/components/approval-records.tsx` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U137 | `web/src/components/agent-editor.tsx` | `crates/acedia-ui/src/panels.rs` | in_progress |
| U138 | `build.sh`, `dev.sh`, `start.sh`, `start.bat`, `install.sh`, `update.sh`, `reset-password.sh` | `scripts/build.sh` | planned |
| U139 | `scripts/verify.sh`, `scripts/backup.sh`, `scripts/rotate-secrets.sh`, `scripts/rotate-secrets main in cmd/artex` | `crates/acedia-cli/src/main.rs` | in_progress |
| U140 | `scripts/assessment_waf_check.py`, `scripts/posture_check.py`, `scripts/xbow_bench.py`, `scripts/benchmark/*` | `scripts/verify.sh` | planned |
| U141 | `skills/*/SKILL.md` (14 directories)` | `crates/acedia-integrations/src/skills.rs` | in_progress |
| U142 | `wordlists/*` | `assets/wordlists/README.md` | planned |

## unfinished behavior

[feature-inventory.json](<feature-inventory.json>) records individual tests and gaps where known. a row without test references is unverified. the largest open areas are:

- no json http api, route permissions, jwt auth, sse streams, health or readiness endpoints (U003, U004, U005, U007).
- no container sandbox runner, exec wrapper or privilege-dropping identity checks. process execution stays disabled until an operator selects the local development backend, which runs agent commands on this machine without a sandbox. proxy environment variables on that backend do not enforce network isolation (u087–u092, u096).
- local tool receipts now commit with their audit rows and support cursor paging, [recovery](<installation.md#reviewing-tool-activity>) and per-worker retention. full session history, main-agent segments, live sse catch-up, quarantine repair and approval-to-execution navigation are missing (u023, u049–u050, u133).
- [task controls](<installation.md#selecting-a-task>) now check the rendered selection against the live runtime. a saved pause survives restart. global scheduling, delayed intents and a cross-process execution lease are missing. two engines can still act before either saves. tool effects, evidence files, receipts and workspace changes commit separately. the sqlite migration does not validate previous migration hashes (u009–u010, u012, u045).
- the desktop shows metadata for the selected task's most recent 200 exchanges, without urls, headers or bodies. that is not an audited body reader, a complete record history or a live feed. local layout settings do not include upstream localization, sidebar or density preferences (u058, u129, u132).
- [local review](<installation.md#reviewing-operator-requests>) records the decision, matching intent or scope change and audits in one transaction. a [direction that waits without a request](<installation.md#a-direction-that-waits-without-a-request>) is listed for review and can be cancelled, which lets its task settle. the application keeps unanswered requests pending. remote authentication, durable expiry, full rule and model attribution, execution links, exports, global desktop review and batch decisions are missing (u075, u079, u085–u086, u094, u136).
- the recording mitm proxy captures http and https for started tasks, and socks5 connect with raw tcp recording and the opt-in udp associate are bound to tasks, and declarative rewrite rules run in the proxy, har 1.2 import and export exist and websocket and server-sent event streams are recorded, and the identity diff of two records exists, but transparent capture and tamper hooks are missing (U065, U066, U073).
- the [conversation with the main agent](<installation.md#writing-to-the-main-agent>) runs with twelve fixed tools and is stored with the task. the goals, retester and auto roles, endgame settlement, cold-graph digests, tool rag and the database-editable prompt catalog are missing, and so are chat triggers and a streaming reply (U013-U015, U024-U026).
- `update_finding_report` replaces a same-task report by **node id** and assesses its claims against stored proof. a conflicting evidence version refuses the write. an omitted version with existing bindings makes nonempty text stale. the [findings panel](<../results/ui_snapshots/reports.png>) shows triage, assessment and freshness separately. the reporter lifecycle, capture and binding switches, independent triage before the first report, report workflow states and cross-task inheritance are incomplete (u016, u020, u038–u039, u051–u053).
- [task markdown](<installation.md#exporting-a-task-report>) includes at most 8 kib of detail per finding. [full markdown](<installation.md#exporting-a-single-finding>) uses the **standalone id**. both warn about stale reports and omit `false_positive`, `duplicate` and `ignored` dispositions. creation-time ordering within severities, complete quality states, batch selection, upstream csv columns and evidence bundle writing are missing (u057). the [offline verifier](<installation.md#verifying-a-received-findings-archive>) checks received archives (u055). independent retests and reference-aware cleanup across archives and workspaces remain incomplete (u054, u056, u060–u061, u126).
- `diff_identity` compares two recorded exchanges offline. it omits body comparisons for unsupported encodings, including brotli (u069).
- `expand_digest`, `report_planning_wait`, retest recording, knowledge lookup, dnslog, ghidra, mcp, skill and custom-tool mutation, web search and the interactive shell return an explicit not-implemented or capability error (u016, u029, u041, u056, u095, u106–u111, u116).
- coverage-mode Active-SLAM frontier materialization, 2,000-cell / 32-class caps, built-in profiles, `record_coverage` / `coverage_report` / `prove_goal` / `met_goals` integration, planner prompt framing and operator waivers work in the agent runtime, while desktop task-form and cli flags for coverage mode and cell waivers are not yet exposed (u035).
- notifications, chat bridge, scopeSentry sync, archives, enrichment, lessons and update checks are not implemented (U106-U122, U127).
- the [models form](<installation.md#adding-a-model-profile>) creates, edits and removes a local profile, and the agents panel binds an ordered chain to one task. the offline check reads saved settings, not the provider. priority, health-based failover, per-role assignment, discovery, connection probes, gateway headers, streaming, retry overrides, persistent health and usage remain incomplete (u097–u105).
- the [citation counter](<installation.md#counting-citations-in-existing-reports>) summarizes local reports only. it is not a scanner, template engine, cve database or confirmation step. it does not change any upstream row status.
- the desktop engine runs only while the operator has it on for the session. it steps running tasks one at a time in one thread, leaves an idle or failing task alone, and is not a cross-process lease. tool effects, the workspace and receipts still commit separately. there is no wrap-up prompt, endgame settlement or operator control of the task budget (U009, U031, U131).

## additions beyond upstream

these have no upstream row. they are recorded in the [machine-readable inventory](<feature-inventory.json>) under `additions`.

| id | addition | acedia code | evidence |
| --- | --- | --- | --- |
| A001 | task form with authorized host targets and an objective | `crates/acedia-ui/src/forms.rs` | three runtime and pointer tests |
| A002 | operator intent form, scope rules and direction controls | `crates/acedia-ui/src/forms.rs` | six runtime and pointer tests |
| A003 | session engine that advances running tasks | `crates/acedia-runtime/src/engine_loop.rs` | two runtime tests and one desktop test |
| A004 | nuclei scan of allowed targets with a one-day memo | `crates/acedia-agent/src/runtime/nuclei.rs` | nine tests with a local stand-in program, and one with an installed engine |
| A005 | execution backend and nuclei settings | `crates/acedia-runtime/src/lib.rs` | one runtime test and one cli test |
| A006 | bounded budget, closing rounds and the lessons they keep | `crates/acedia-agent/src/engine.rs` | engine, runtime, model, report, desktop and cli tests |
| A007 | profile editing and the model chain of a task | `crates/acedia-runtime/src/profiles.rs` | one runtime, one cli and one pointer test |

a004 is tested with a local stand-in program. when a nuclei engine is installed, one test also runs it against a laboratory on the loopback interface. the engine never uses a proxy for a loopback address, so that scan leaves no recorded traffic. no real target was scanned. a scanner match is third-party intelligence and never becomes a finding without a recorded proof.

## verification rule

`scripts/check-inventory.py` rejects a row marked `implemented` if its `acedia` file is missing or `verification` is empty. a code-mapping table is not sufficient evidence of feature parity; workspace tests, offline integrations and ui snapshots are required separately.
