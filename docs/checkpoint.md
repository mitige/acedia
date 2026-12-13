# checkpoint: data envelopes, worker loop guards, finding dedup, stateful leases and coverage frontier

the working tree is based on `0e22d6f`, above the foundation `f90686f`. the local artex reference remains clean at `e847595863762a17a5772f5601dc235c467f15b2`. parity is incomplete.

**before opening an existing home:** back up the stopped application and its original key together. a normal database open migrates to schema 3 even if you never save. a stored report update uses a newer sealed workspace format within schema 3. see [installation and recovery](<installation.md#before-opening-an-existing-home>).

## data envelopes, worker loop guards, finding dedup, stateful leases and coverage frontier

**planner, chat and worker prompts lacked unified nonce-framed envelopes, worker loops lacked deterministic fail/poll/gate-constant breakers, finding registration lacked deterministic and advisory deduplication, mutation leases lacked heartbeat reclaim and queue caps, and coverage-mode Active-SLAM frontiers did not exist.** four upstream rows (`U027`, `U030`, `U037`, `U084`) are now implemented and verified, and `U035` moved to `in_progress` with its core runtime and tests in place.

- **code-owned data envelopes (`U027`).** [envelope.rs](<../crates/acedia-agent/src/envelope.rs>) frames derived target content under a per-message 32-hex nonce (`[[ACEDIA_DATA nonce=... field=...]]`), neutralizes embedded `ACEDIA_DATA` stems, defaults on (`ACEDIA_UNTRUSTED_BOUNDARY=0|false|off|no` to disable), splits `graph_overview` so operator-owned `task` and `goals` remain outside the envelope while derived intent summaries, findings, assets, lessons, trees, continuations, denials, coverage frontiers and MCP text stay inside, and is wired across `run_planner_round`, `execute_claimed_in`, `converse` and `closing_round` in [engine.rs](<../crates/acedia-agent/src/engine.rs>).
- **worker loop guards (`U030`).** [loops.rs](<../crates/acedia-agent/src/loops.rs>) adds `FailLoopDetector` (stops after 3 identical `(tool, canonical_input, error)` failures, clears on later success, excludes budget wrap-up refusals), `PollLoopDetector` (stops after 3 identical read-only polls interleaved with `sleep`, normalizing out per-request `exchange_id` and `duration_ms` from JSON HTTP responses), and `GateConstantDetector` (records a deduplicated `gate_constant` fact at 3 distinct inputs returning identical HTTP `(status, length, body_hash)` on `(host, path)`, closes matching active hypotheses, and trips a value-sweep handoff at `N + 3`). all three run inside [engine.rs](<../crates/acedia-agent/src/engine.rs>) for worker runs and hold the intent for operator guidance on trigger.
- **deterministic and advisory finding deduplication (`U037`).** [duplicates.rs](<../crates/acedia-agent/src/duplicates.rs>) computes a deterministic 3-axis SHA-256 fingerprint across normalized vulnerability class, sorted asset IDs (or URL host) and normalized endpoint path/parameter names (skipping ambiguous axes), searches active findings in the same task and same-company shared-asset tasks while ignoring dismissed (`false_positive`, `duplicate`, `ignored`) findings, and provides an optional `/v1/systemone` advisory `SystemOneClient` (max 10 ranked candidates, default threshold `0.5`, disambiguated `duplicate_of_finding_id` / `duplicate_of_node_id`, always failing open on transport or parse errors). wired into [report_finding_async / report_finding](<../crates/acedia-agent/src/runtime/write.rs>).
- **stateful per-host mutation leases (`U084`).** [exec.rs](<../crates/acedia-agent/src/runtime/exec.rs>) adds `ACEDIA_STATEFUL_GUARD` (default on), `ACEDIA_STATEFUL_LEASE_TTL_S` (default 900s, cap 86400s), heartbeat tracking and stale-lease reclaim, ownership-checked `LeaseGuard` drop (so a stale outer guard never deletes a reclaimed lease, and same-holder reentrant calls renew heartbeat without dropping the outer lease), a 1,024-key lease table cap, and a 16-waiter cap per `(task, host)` in `wait_for_lease`.
- **coverage-mode Active-SLAM frontier (`U035`, `in_progress`).** [coverage.rs](<../crates/acedia-agent/src/coverage.rs>) and [model.rs](<../crates/acedia-core/src/model.rs>) add `TaskMode` (`goal` / `coverage`), `FrontierCell` (`(surface, risk_area, actor)` bounded to 2,000 cells/task and 32 risk classes), built-in profiles (`web_api`, `auth_access`, `recon_surface`), `record_coverage` (`risk_area`/`actor`), `coverage_report` frontier summaries, planner/wrap-up frontier blocks, operator waivers, and completion blockers in `prove_goal` and `met_goals`. desktop task-form and CLI coverage-mode/waiver controls remain pending, so `U035` stays `in_progress`.

**what was observed.** `acedia-agent` ran 118 tests (0 failures), including unit tests for all four new modules, end-to-end `AgentEngine` tests for `DataEnvelope` and all three worker loop guards (including real loopback HTTP polling and gate-constant sweeps), and runtime tests for coverage-mode `prove_goal` gating with real sealed evidence, deterministic + loopback `/v1/systemone` deduplication and fail-open behavior, and stateful lease reentry, stale reclaim, and waiter/table caps.

the inventory now counts 23 implemented rows, 84 in progress and 35 planned. [u027](<feature-inventory.md>), [u030](<feature-inventory.md>), [u037](<feature-inventory.md>) and [u084](<feature-inventory.md>) bring the total to twenty-three.

## complete hypothesis tree, capabilities, leases and egress denials

**the hypothesis tree missed several core mechanisms from `solve-anything`, `task_brief` omitted host mutation leases and capability lists, and observed egress denials were never recorded as facts.** both `U042` and `U043` are now complete and backed by runtime and core tests.

- **full `solve-anything` hypothesis engine.** [hypothesis.rs](<../crates/acedia-core/src/hypothesis.rs>) now clamps single evidence updates to `[-4, 4]`, runs `0.25x` soft bayesian backpropagation to active direct parents, records counterexamples (`-1.35` log-odds, `-0.25` parent backup, stalling weak branches), audits security barrier rules (`waf_constant_gate`, `egress_scope_wall`, `auth_boundary_missing_cred`, `crypto_or_sandbox_wall`), tracks evidence freshness horizons (`recheck_horizon_secs`), computes `TreeMetrics` (`global_struggle_score`, `branch_diversity`, `context_rot_risk`, `conformal_abstain_risk`), runs mc-nest softmax nash + puct + reppo repulsive diversity portfolio recommendations (`recommend_step`), routes all nine impasses in fixed precedence order (`evidence_stale`, `barrier_hit`, `context_pollution`, `bad_latent_basin` added alongside existing triggers), and manages structured `QuestionTicket` / `HumanInsight` workflows that spawn `HumanFork` branches on answer.
- **closed hypotheses, capabilities and active-lease guards.** [add_intent](<../crates/acedia-agent/src/runtime/write.rs>) blocks variants of closed hypotheses by explicit id or normalized direction/claim unless both `new_evidence` and `reopen_reason` are supplied, warns (or blocks under `ACEDIA_CAPABILITY_STRICT=1`) when consuming closed capabilities or omitting gains, and rejects competing mutating directions against a host holding an active mutation lease unless `wait_for_lease: true` is set. [task_brief](<../crates/acedia-agent/src/runtime/graph.rs>) now includes `lease_status`, `capabilities_held`, `capabilities_required`, and `capabilities_closed`, and excludes capability and egress-denial records from `last_facts`.
- **observed egress denials as graph facts.** [egress_denials.rs](<../crates/acedia-agent/src/egress_denials.rs>) sanitizes refused hosts to prevent line injection, records scope/egress/dns refusals as `kind: "egress_denial"` facts without widening scope or creating findings, evaluates live `approved_now` / `no_dns_address` / `not_approved` state against current task scope, renders a nonce-enveloped `[egress denials (code-owned)]` block into the planner prompt, and surfaces them in `hypothesis_tree`.

**what was observed.** [ten hypothesis-core tests](<../crates/acedia-core/src/hypothesis.rs>), [two egress-denial tests](<../crates/acedia-agent/src/egress_denials.rs>), and [two new runtime tests](<../crates/acedia-agent/src/runtime/tests.rs>) proved parent backprop, barriers, counterexamples, stale evidence, portfolio recommendation, question tickets, `task_brief` lease/capability exposure, active-lease intent blocking, closed-hypothesis direction matching, and egress-denial approval transitions.

the inventory now counts 19 implemented rows, 86 in progress and 37 planned. [u042](<feature-inventory.md>) and [u043](<feature-inventory.md>) are the eighteenth and nineteenth.

## optimized nuclei pipeline and offline local discovery

**nuclei could run only with manually entered paths, ignored the active noise governor, and lacked tech-aware two-phase filtering or asset-graph feedback.** the scanner pipeline now auto-discovers existing local installations offline and couples template selection, pacing and result triage to the live task graph.

- **offline local discovery.** [NucleiConfig::discover](<../crates/acedia-agent/src/runtime/mod.rs>) inspects local environment variables (`ACEDIA_NUCLEI_BIN`, `ACEDIA_NUCLEI_TEMPLATES`, `NUCLEI_TEMPLATES`), `PATH`, `~/.config/nuclei/.templates-config.json` and standard local directories without touching the network or downloading templates. exposed through `acedia settings nuclei --detect [--rate-limit N] [--concurrency N]` and the `detect installed` button in `settings`, plus a one-click `queue nuclei scan` button in `assets` once configured.
- **noise-profile coupling and fast-fail bounds.** [nuclei_scan](<../crates/acedia-agent/src/runtime/nuclei.rs>) reads the active `NoiseProfile`, caps `-rl` and `-c` to the profile's rate and in-flight limits, switches to the paced recording proxy link when pacing is active, and sets `-bs`, `-mhe 20`, `-timeout 5` and `-retries 1` so unresponsive hosts do not exhaust the scan window.
- **canonical targets and memo deduplication.** default ports (`:80` on http, `:443` on https) and URL fragments are stripped before batch deduplication, and `severity` / `tags` comma lists are sorted and deduplicated so equivalent selections share the 24-hour scan memo.
- **two-phase tech-aware scanning and graph feedback.** `mode: "tech"` runs a fast fingerprinting pass (`exposure,misconfig,tech`); `mode: "targeted"` or `auto_tags: true` derives template tags on token boundaries from task facts, company assets and recorded response headers (`Server`, `X-Powered-By`, etc.) against a curated allowlist. matches are deduplicated and ordered critical-first, top URLs are returned in `verify_next`, and newly discovered non-root in-scope endpoints are inserted into the company asset graph. [planner and worker prompts](<../crates/acedia-agent/src/prompts.rs>) now instruct the two-phase workflow and require recorded HTTP verification before `report_finding`.

**what was observed.** [four new stand-in tests](<../crates/acedia-agent/src/runtime/nuclei_tests.rs>) proved noise-profile rate/concurrency coupling, canonical port/selection memo hits, tech/targeted tag derivation, severity sorting and asset-graph feedback, and hermetic offline discovery. [the real local loopback test](<../crates/acedia-runtime/src/tests/desk.rs>) ran installed `nuclei` v3.11.1 through the recording proxy with all new flags, [a cli test](<../crates/acedia-cli/tests/desk.rs>) proved `--detect` with custom limits, and [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) proved `detect installed` and `queue nuclei scan`.

the inventory remains at 17 implemented rows, 88 in progress and 37 planned.

## desktop audit and target-aware intents

**queuing an intent from the desktop could not name a target, and several controls across settings, approvals, forms and agents were dead or misleading.** the operator workflow across the six workspaces was audited end-to-end and wired to live runtime state.

- **target-aware intents.** [queue_directed_intent_with_target](<../crates/acedia-runtime/src/edits.rs>) accepts an optional scoped target (`--target` on `acedia task intent`, and the `target (optional)` input plus clickable in-scope quick-pick chips in [intent_form](<../crates/acedia-ui/src/forms.rs>)). targets are normalized, checked against company deny rules and task scope, prefixed into the intent detail, inserted into the company asset graph when new, and anchored to the queued intent node.
- **working settings and startup sync.** the four `noise governor` chips in [settings](<../crates/acedia-ui/src/panels.rs>) had no action handler and hardcoded `quiet` as active; they now drive `UiOp::SetNoise` and update the live `request pacing` line. `settings` also exposes a `capture proxy` toggle and nuclei `rate limit` / `concurrency` fields plus a clear button. [live_state](<../crates/acedia-ui/src/host.rs>) now loads persisted `noise`, `posture` and capture proxy state on startup.
- **approvals and operator questions.** switching from `decisions` back to `pending` or `history` in `approvals` previously left `approval_decisions` stuck on; the tabs are now mutually exclusive. pending `bash` approvals now read `allow once` instead of `add to task scope`. pending `operator question` requests render an inline answer editor so the operator can type a reply before releasing the intent.
- **form layout and panel polish.** action buttons now appear above validation notices across all six forms so notices never push save out of the window; duplicate notice rendering in `scope_form` was removed; `add intent` and `add scope` toggle cleanly without wiping typed text; `tasks` combines engine, capture and budget buttons cleanly; `agents` lists `main agent`, fits `rotates chain` inside the row width, and removes the stale footnote claiming the main agent did not run; `assets` prints `root domain` instead of `rootdomain`; `integrations` makes the `nuclei` row jump to `settings`.

**what was observed.** [three new desktop tests](<../crates/acedia-ui/src/host/selection_tests.rs>) drove pointer clicks and keyboard input through the real runtime for target quick-picks and out-of-scope refusal in `intent_form`, live `settings` noise chips, capture toggle and startup state reload, and `approvals` tab switching, `allow once` labeling and inline operator question answers. `acedia-ui` passed 92 tests, all workspace tests passed, and all twelve debug and release snapshots matched byte for byte.

the inventory remains at 17 implemented rows, 88 in progress and 37 planned.

## a portable archive of recorded traffic

**recorded traffic could leave a home only as a har document.** the traffic of a home is sealed with the key of that home, so its files cannot be read in another one. a har document travels, but it holds neither the raw values of sensitive headers nor the labels that keep the trace of a rewritten request, and it decodes bodies in a form of its own. [an archive](<../crates/acedia-net/src/archive.rs>) now holds both.

- **what it is.** a directory. `traffic.json` holds the exchanges with exactly the named hosts, as the home stores them, with their labels and the raw values of their headers. the bodies lie beside it in `blobs`, each under the hash of its content, so that two exchanges with one body share one file and nothing is expanded into the manifest.
- **how it is read.** the exchanges are read under the one lock of the book, so each body, its headers and its record come from one point in time. they are written in order of time and arrival, and the hosts are read in lower case without the dot that marks a name as fully qualified, so that two exports of the same hosts hold the same exchanges.
- **how it is restored.** an exchange the home already holds is left as it is. a restore can be repeated after a failure, and nothing of a live home is replaced by an older copy. a manifest of another version, a body that does not match its hash and a missing body are refused before anything is stored.
- **where to reach it.** `acedia traffic export-archive` and `acedia traffic import-archive`. each leaves an audit row.

**what is plain and what is not.** the files of an archive are plain on disk. they hold what was recorded, sensitive headers included, because an archive sealed with the key of one home could not be read in another. the archive of the reference is plain for the same reason. the guide tells an operator to keep an archive where they keep the home.

**differences from the reference.** that application has two versions of its archive, and the first carried no trace of a rewritten request. acedia has one version. the trace of a rewritten request lives in the labels of an exchange in acedia, and the archive carries it as it is, without inventing a snapshot of a rule.

**what was observed.** [two tests of the archive](<../crates/acedia-net/src/archive.rs>) wrote one in a home and restored it in another with another key, and saw the raw headers opened there, the bodies whole and the labels kept. they saw a home keep an exchange it already held, a limit stop an export, and a manifest of another version, a damaged body and a missing body refused. [a test of the application](<../crates/acedia-runtime/src/tests/desk.rs>) and [a test of the command line](<../crates/acedia-cli/tests/desk.rs>) moved traffic between two homes and saw the audit rows.

the inventory now counts 17 implemented rows, 88 in progress and 37 planned. [u062](<feature-inventory.md>) is the seventeenth.

## the pace of requests

**no request was ever paced, and none could be.** the proxy held a pacer from the start, but it was switched off and nothing could switch it on. an operator can now choose a noise profile, and the requests of a command are paced through the recording proxy.

- **the profile.** `off`, the default, lets no request wait. `quiet` sends two requests a second to one host, `balanced` five and `aggressive` twenty, each with a burst. `acedia settings noise --profile quiet` sets it, and the approvals panel of the desktop has a `noise` row.
- **what is paced.** a command reaches the network through the recording proxy of its task, and the proxy address it is given carries a mark. the proxy paces each request of a marked connection before it goes upstream. the requests of acedia's own http tool carry no mark, because that client paces them itself, by the same profile. so each request is paced once.
- **the wait.** it waits for a token of the bucket of the host, for the host to cool off after it refused too many requests, and for a random delay of at most a quarter of a second. it takes no place among the requests in flight, caches nothing and retries nothing. it ends at most thirty seconds after it began, so pacing never stops a command for good.
- **a best effort.** a command that ignores the proxy, or drops the mark, is not paced. this is not a boundary.

**one difference from the reference.** that application marks a command by a fixed name in the address of the proxy. acedia's proxy knows a task by the credentials in that address, so the mark is a fixed suffix on the name of the task there. the token is never touched, and the credentials of a marked address still name the task.

**what the tests settled.** a lower bound on one wait is not a sound assertion. while the first requests of a burst wait for their own jitter, the bucket refills, so the next request can wait much less than half a second. the test of the pacer now checks what is deterministic: the bucket holds one request less, a refusal of the host holds the next request back, and another host has a bucket of its own. that a command is held back is shown by a run through the proxy, where six marked requests take more than seven hundred milliseconds and six unmarked ones a third of that.

**where the control went.** the tasks panel is full: one more row in it pushed a chip of the scope rules out of the window, and an existing test said so. the control sits in the approvals panel, with the other controls of the proxy.

**what was observed.** [a test of the address](<../crates/acedia-net/src/access.rs>) saw the mark ride on the name of the task and leave the token alone. [two tests of the pacer](<../crates/acedia-net/src/noise.rs>) saw the bucket, the cooling-off and the names of the profiles. [a run through the proxy](<../crates/acedia-net/tests/local_lab.rs>) saw a marked client paced and an unmarked one not, every request recorded under its task, and the credentials sealed in the view. the setting, the command, the desktop and the address of a command were each covered by a test.

the inventory now counts 16 implemented rows, 89 in progress and 37 planned. [u074](<feature-inventory.md>) is the sixteenth.

## the rules of a scope

**a rule of a scope could name a host, a suffix of a name or a range, and only in one writing.** the reference knows eight kinds of rules, stores each in one form and reads a target in the same form. [acedia's rules](<../crates/acedia-core/src/guard.rs>) now do the same.

- **eight kinds in one pattern.** a host or an address, exactly. `*.example.com`, on a boundary of names. `cidr:network/prefix`. `fuzzy:name`, a part of a name. `fuzzyip:address`, a part of an address. `url:https://host/path`, a URL as it is written. `fuzzyurl:/path`, a part of a URL.
- **one form on both sides.** `*.Example.COM.` and `*.example.com` are one rule. an address of the sixth version written in full and written shortly are one address. a name in another writing becomes the name a lookup uses. a target is read in the same form, so a rule and a target spelled differently still meet. until now a name in upper case was refused instead.
- **a rule that would never match is refused, with its reason.** a single label such as `com`, except `localhost`. an address written where a name belongs, with the advice to write the address or a range. a malformed range. a URL outside the `url:` form, with the advice of how to write one. a character that belongs to no name.
- **what decides.** a deny rule that matches stops the call, whatever an allow rule says. a rule about a URL is held against each URL a call declares, and a rule about a name or an address against the host. when several rules match, the most specific kind names the reason.

**what the tests found.** the form of a task refused `localhost`, a real host of one label, along with `com`. the refusal now makes an exception for it. a bracket-less address of the sixth version was read as a URL with a scheme. and two URLs on one host are one target, so my first version kept only the first URL and a rule about the second could not be seen. a target now keeps every URL it was read from.

**a defect of the desktop was found on the way.** when the form of a task refused a rule, its notice was drawn above the buttons. the window is 760 pixels high, and a long notice pushed the save button below it. an operator who corrected the rule could not save. the buttons now come first and stay in place, and the notice is shorter: it names the rule and the reason, and no longer repeats the list of kinds, which the hint of the field shows.

**one limit.** acedia resolves no name when it decides. a rule about an address is held against an address a call declares, and not against the addresses a name resolves to. the reference resolves a name when it pins a target. the inventory says so.

**what was observed.** [three tests of the rules](<../crates/acedia-core/src/guard.rs>) stored each writing in one form, matched each kind with what it names and what it must leave out, and refused each invalid rule with its reason. [a test of the gate](<../crates/acedia-core/src/targets.rs>) held a rule about a URL against two URLs of one host. [a command test](<../crates/acedia-agent/src/runtime/tests.rs>) saw a denied path stop a command while another path on the same host went on. the storing of a rule and the notice of the form were each covered by a test.

the inventory now counts 15 implemented rows, 90 in progress and 37 planned. [u048](<feature-inventory.md>) is the fifteenth.

## the targets a tool call declares

**a command was read for a target by a short rule of thumb, and no other tool was read at all.** the reference reads what a call declares with a set of careful rules. [they are ported now](<../crates/acedia-core/src/targets.rs>), with the cases of its own tests.

- **what is read.** a web tool names its target exactly. a command is read for a URL with a scheme, an address, an address with a port, a name with a port, a range of addresses and the `/dev/tcp` paths. a bare name is not a target of a command, because a file name such as `x.py` is a valid name.
- **every other tool is read too.** a tool that is not on the fixed list of tools which name no target has each string of its input read in the same way. a tool added later is gated by default. before this round only the command tool was read.
- **what is left out on purpose.** a version number such as `Chrome/156.0.0.0`, a file name, a time, a slice bound in code and an identifier with a subscript. each of them looks like an address or a name with a port.
- **other writings of one target.** `http://2130706433/`, `http://0x7f000001/` and `http://127.1/` all name `127.0.0.1`. a name in another writing becomes the name a lookup uses.
- **a range.** a range of addresses is granted only by a rule that holds the whole of it, and is stopped by a deny rule that covers any part of it. a range that no rule holds cannot be granted by one request. the command waits and the reason names the range, so that an operator can add a rule for it.

**two faults of my own were found by the tests.** a helper that decides whether a token really ends gave the wrong answer for a dot that continues a number, so the first four parts of a five-part token were read as an address. and the mask of a range of the fourth version was built across all the bits of the stored number, where the address uses only the low ones. every range then appeared to overlap every other one. the test of ranges was weak enough to pass with that fault. it now holds cases that separate the networks.

**three existing tests refused the first version of the wider gate, each for a good reason.** the scan by nuclei holds its own targets against the scope, and it met the general gate before its own rules. the tool that records assets checks each value against the scope itself, and the general gate asked a second time about a URL among the values. both are now left to their own rules. the shell tools that send text to a session are read, as the reference reads them.

**what this is and what it is not.** it reads what a call declared. it does not prevent a connection that nothing declared. acedia refuses a shell expansion in a command before any target is read, so a command cannot hide a target behind a variable. a command that names a target may run only through the recording proxy of its task.

**what was observed.** [four tests of the reading](<../crates/acedia-core/src/targets.rs>) took the cases of the reference: a target in each of its written forms, some fifty commands with every look-alike, the reading of each tool, and the gate for a range. [two tool tests](<../crates/acedia-agent/src/runtime/tests.rs>) saw a command name a range that a rule holds and one that a deny rule stops, and saw a tool that no list knows get gated like a command.

the inventory now counts 14 implemented rows, 91 in progress and 37 planned. [u078](<feature-inventory.md>) is the fourteenth.

## decisions on tool calls and the narrower guard of the planner

**nothing kept the decisions on commands, and the planner was held by the same rules as a worker.** the area that wires the rules, the gate, the judge and the records is now whole. it took four rounds: the gate of a task, turbo mode, the judge, and now the two parts that were missing.

- **every decision on a call is kept.** a ring holds the last two thousand decisions on commands and on scans. only the final decision of a call is kept: a command that a rule allowed and the target gate then stopped is one block, never an allow. a call that was refused before any rule was consulted leaves no entry.
- **results are counted by their class.** each command that ran is counted as refused by the target, failed or well. a planner can read that a target refuses commands and change its approach instead of trying again at a filter. a command that waits for an operator, or that the guard stopped, did not run and is not counted.
- **the approvals panel has a `decisions` view.** it lists the eight newest decisions of the selected task with the command and the reason of a block. a command that looks as if it carries a secret is withheld there, as it is in the requests.
- **the planner runs under a narrower guard.** the planner and the main agent pass through the built-in denials and the target gate alone. a program that can run arbitrary code or cause unbounded damage is stopped for them, where a worker may bring such a command to an operator. no rule of the operator and no judge is applied to them. a call of theirs that passes leaves no entry, and a call that is stopped leaves one.

**a gap of my own was found on the way.** since [the round on the target gate](#the-target-gate-and-the-posture-of-the-unfinished-tasks), a task whose gate was switched off let a request through the proxy to a host that no rule named. a command naming that host still raised a request. the command path now reads the gate of the task as the proxy does. with the gate off, such a command goes past the gate and no rule is added for the host. it still needs the recording proxy of its task before it may reach the network, and that rule stopped every such command in the tests.

**what the tests settled.** a compound command is refused by the guard of commands and is a decision. a call with no command at all is refused before the guard and is none. a worker's blocked call stands beside a planner's in the ring. a command that waits for an operator has no result to count.

**one clause that cannot apply.** the reference also knows a mode of labelled requirements for its judge. acedia has the closed-question judge only, so no answer to a requirement can fall back to caution. the inventory says so.

**what was observed.** [a test of the guard](<../crates/acedia-core/src/guard.rs>) sorted results into the three classes. [three tool tests](<../crates/acedia-agent/src/runtime/tests.rs>) saw each call keep one decision and only its final one, saw the ring keep two thousand and drop the oldest, saw the planner pass a rule that stops a worker and get stopped by a built-in denial and by the gate, and counted the results of the commands that ran. [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) saw the view list the decisions, withhold a secret and keep the decisions of another task apart.

the inventory now counts 13 implemented rows, 92 in progress and 37 planned. [u081](<feature-inventory.md>) is the thirteenth.

## a judge for a command that no rule decides

**a command that no rule decided always waited for an operator.** an operator can now name a model profile as a judge for such commands. the judge is the closed-question judge of the reference, and [its code](<../crates/acedia-core/src/judge.rs>) keeps the model on a short leash.

- **the model decides nothing.** it answers eight fixed questions about the one call, each with `yes`, `no` or `unknown` and one line of evidence. the decision is taken in code from the answers.
- **what denies and what asks.** an answer of `yes` to a destructive question, or to the question about the operator's policy, denies the command. an answer of `unknown` to one of those questions, or to any question of a command that may write, asks an operator. a read-only command is allowed, and so is a normal technique of the trade.
- **the reply is read strictly.** prose, a code fence, a missing answer, an answer outside the three words, a line of evidence that is too long or broken: each is refused, and the command waits. a judge that fails, or arguments too large for it, lead to the same. nothing is ever allowed because a judge could not be asked or understood.
- **the judge sees one call and nothing else.** it is not told what came before. it is one profile of its own and shares no chain with the work of a task.
- **a rule outranks it.** a rule that matches a command decides before any judge is asked. a command that a rule denies, a program that can run arbitrary code or cause unbounded damage, and a question put to an operator never reach it.
- **the record says where a decision came from.** each judged request keeps the model that answered, its eight answers and the reason of the decision.

**where it is named.** `acedia settings judge --profile <id>` names a saved profile, and `--off` removes it. in the desktop, the models panel has `use as judge` beside each profile. naming a judge lets commands run without an operator, so the first click only asks. the choice is kept with the home.

**what the tests taught about the examples.** three commands i first chose for the tests never reach a judge, and rightly so. `rm`, a service manager and a shell can run arbitrary code or cause unbounded damage, and acedia keeps them for an operator whatever their arguments. the tests now use an ordinary client with a destructive request. and the tools refuse any arguments over 64 kilobytes before a handler runs, so the larger cap of the judge cannot be reached through the command tool. it stays as a guard, and a test of the judge itself covers it.

**one difference from the reference.** that application can carry a policy written by the operator and the current message of the operator into the review. acedia carries neither, and its judge answers the question about the operator's policy without one. only the command tool waits for an operator on a rule, so only that tool is judged.

**what was observed.** [four tests of the judge](<../crates/acedia-core/src/judge.rs>) followed the decision through each rule, refused every form of reply that is not the exact answer object, saw every failure ask an operator, and checked that the prompt names every question. [two tool tests](<../crates/acedia-agent/src/runtime/tests.rs>) saw a command allowed with its record, a destructive request denied with its reason, an undecided command left to an operator, a failing judge and a prose reply leave the command waiting, and a matching rule decide before any judge was asked. the naming of the judge was covered by a runtime test, a command line test and a desktop test.

the inventory now counts 12 implemented rows, 93 in progress and 37 planned. [u082](<feature-inventory.md>) is the twelfth.

## turbo mode for a task

**turbo mode let a command through and left no trace of it.** the guard of a task in that mode answered a command at once. no request was kept, so nothing said afterwards what had been accepted without an operator. the mode could not be switched on. it now follows the reference.

- **what turbo decides.** a request of a task in the mode is accepted at once, and the request is kept with `turbo` as the one who decided. an operator is not recorded as having decided it.
- **what is left to an operator.** a command that a rule denies. a command that cannot be read as a whole. a question a worker puts to the operator. a request that belongs to no task. each of these waits as before.
- **a gated target.** turbo accepts it the way an operator's approval works: the host becomes an exact rule of the task, in the same change. one function in the model serves the operator and turbo, and the record says which of them decided. with the target gate of the task switched off there is nothing to grant, and turbo accepts no target. an operator is refused the same way.
- **the mode and a decision never interleave.** the mode is read again in the same lock of the workspace in which the request is decided. an acceptance cannot land after a switch off. a request that waits while the mode is switched on is accepted without further action.
- **the switch.** the mode belongs to one task. `acedia task turbo` sets it. in the desktop, the tasks panel has a control beside the gate. turning the mode off happens at once. turning it on lets the task act on its own, so the first click only asks. each switch is tied to the task as it was selected and leaves an audit row. the warning of [the last round](#the-target-gate-and-the-posture-of-the-unfinished-tasks) now counts tasks in the mode.

**two holes that the tests found before anything was published.** a request presented a second time was decided a second time, over the record of the first decision. a stored request is now decided only where it lies, and only once. and a question put to an operator was open to turbo, because such a question carries a task once it holds a direction. it is never decided by turbo now.

**one behaviour became simpler for workers.** when an operator or turbo approves a gated target, the command that asked for it used to be refused once more and had to be sent again. it now reads the widened scope and goes on.

**what was observed.** [two model tests](<../crates/acedia-core/src/model.rs>) decided a request of a task in the mode, refused a marked request, a request without a task, an operator question and a second decision, and applied an allowed scope once for an operator and for turbo alike. [a tool test](<../crates/acedia-agent/src/runtime/tests.rs>) ran a command in the mode with its record, saw a denied program wait with the mark, saw a gated target accepted with its rule, and saw nothing granted with the gate off. the switch was covered by a runtime test, a command line test and a desktop test.

the inventory now counts 11 implemented rows, 94 in progress and 37 planned. [u085](<feature-inventory.md>) is the eleventh.

## the target gate and the posture of the unfinished tasks

**the gate of a task could be read and never changed, and nothing said how the tasks stood as a whole.** a task with a scope rule stands behind the target gate. the gate can now be turned off for one task, and the tasks panel warns when unfinished tasks are without a gate or run in turbo.

- **the gate is an operator's choice.** a task without a gate may reach a host that no rule of its scope names. in the desktop, turning the gate on happens at once. turning it off can widen the task, so the first click only asks and a second click changes it, as for removing a deny rule. `acedia task gate` does the same. the change is tied to the task as it was selected, and it leaves an audit row.
- **a choice is told from an absence.** a task whose gate was turned off is marked as the operator's choice. a draft of a company without any rule has no gate and no choice. the posture counts both kinds together and says how many are a choice.
- **what the count covers.** unfinished tasks only. a finished, failed, timed out or archived task is not counted. turbo is counted on its own, because it leaves the gate as it is.
- **a count that cannot be read is not a zero.** the count is read from the stored tasks, again on every change and every fifteen seconds. when another process changed the tasks while the desktop was open, the read fails and the panel says that the count is unavailable.

**a first version of the refresh was too broad.** it reloaded the whole workspace into the desktop every fifteen seconds. two existing tests refused it: one expected no redraw, and one found its list of traffic rebuilt under a click. the refresh now reads the count alone, and the rest of the desktop changes only when an event brings it.

**what was observed.** [a model test](<../crates/acedia-core/src/model.rs>) counted tasks in each phase and told a choice from an absence. [a runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) saw a stale selection refused, an audit row written, the count withheld from a runtime that fell behind, and the choice kept across a reopen. the command line, the two-step control and the unavailable count were each covered by a desktop or command line test.

**what was missing then.** no control put a task in turbo mode, so that count stayed at zero. [the next round](#turbo-mode-for-a-task) added the switch.

acedia has no event for a window that regains focus. the count is read on every change and every fifteen seconds instead.

the inventory now counts 10 implemented rows, 95 in progress and 37 planned. [u130](<feature-inventory.md>) is the tenth.

## the coverage ledger of a task

**verdicts on assets were recorded one by one and never gathered.** a worker could record that an asset was tested, ruled out or needs a follow-up, and nothing said how much of the scope was examined or what was still open. the [coverage ledger](<../crates/acedia-core/src/coverage.rs>) now answers that, with the rules of the reference application.

- **what it holds.** the newest verdict on every asset of the task's company, the open items, how many findings name each asset, and whether the run was complete.
- **what stays open.** a follow-up, until a later verdict closes it. a negative verdict without its evidence, and a ruled-out verdict without its reason. an asset of the scope with no verdict at all: it is listed first, and it is never clean.
- **when a run is complete.** only when the task reached its end on its own. a timeout, a spent budget, a pause, a failure and a run still going are not complete, and a caveat says so each time. **covered** means the run was complete and nothing is open. a finding is counted with its asset and closes no gap.
- **where to read it.** the assets panel of the desktop shows the summary and names up to eight open items. `acedia task coverage` prints the same with every open item. the agent reads it with a new tool, `coverage_report`, whose answer is framed as data because an asset's value is target text.

**one difference from the reference.** that application records a verdict per surface and risk class. acedia records one per asset. the rules for gaps and completeness are the same in both. the reference also requires a complete record of discovered routes before a claim that the routes are exhausted. acedia has no such claim, and the inventory says so.

**a privacy regression was caught by an existing test.** the first version of the assets panel printed the raw value of each open asset. the asset rows hide the credentials of an address, and a test that checks that a credential never reaches the panel refused the new line. the open items now use the same label as the rows.

**what was observed.** [four tests](<../crates/acedia-core/src/coverage.rs>) listed every kind of open item with an unexamined asset first, closed a follow-up with a later verdict, counted findings without closing a gap, and refused completeness to every ending but a normal one. [a tool test](<../crates/acedia-agent/src/runtime/tests.rs>) saw a report built from a follow-up and from a verdict left by an earlier build. the command line and the assets panel were each covered by a test.

the inventory now counts 9 implemented rows, 96 in progress and 37 planned. [u034](<feature-inventory.md>) is the ninth.

## what each call to a model sent

**a call to a model was known only by the tokens it used.** how large the prompt was, how much of it the tools took, and how much the provider read from its cache were not recorded. the reference application measures each call by size, and [acedia now does the same](<../crates/acedia-llm/src/types.rs>).

- **what is measured.** the system message is split into the part that is the same for every task and the part that names the task. the tools are counted and measured by their serialized size. each message is measured by its serialized size and sorted by role. the size of the last message and of the tool results is kept apart. the tokens the provider reported are kept with it, read and written to the cache included.
- **one row for each call.** a call that fails is measured too, with no usage. a failover leaves one row for each profile that was tried.
- **nothing of the text is kept.** a measurement holds sizes, counts and names. the raw capture of a request is a separate switch, and a test shows that measurement alone keeps no text of the prompt, the tools or the answer.
- **nothing changes in what a provider receives.** the split is told to the pool by a range inside the system message, and that range is never put on the wire. a test checks the four request shapes.
- **where it is kept.** the application stores each measurement in its database, with at most 2000 rows and the oldest dropped first. `acedia llm context` shows the totals and the newest rows. the models panel shows the mean size of a call to each profile and the share read from the cache.

**two things the work found.** the models panel did not refresh after the engine worked in the background, so its call counts stayed stale until something else redrew them. it now refreshes after each step of the engine. and a test of the breakers compared a cooling-off window to an exact number of milliseconds. a millisecond can pass between the two readings of a clock, so the test now accepts a window a millisecond shorter.

**one difference from the reference.** that application splits the system message at one boundary. acedia appends a rule to every system message that no task can edit away, so the part that names the task lies between two boundaries. the measurement uses that range. the default is on, as in the reference, and `acedia settings telemetry --off` turns it off.

**what was observed.** [three tests](<../crates/acedia-llm/src/pool.rs>) measure a request field by field, see one sample per call with no text in it, and see one sample per profile in a failover. [a transport test](<../crates/acedia-llm/src/transport.rs>) shows that no request shape carries the range. [an engine test](<../crates/acedia-agent/src/engine.rs>) ran a planner round and a worker round and saw each measured with both parts of its system message apart. [a runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) saw the rows stored, the setting kept across a reopen and the history bounded. the command line and the models panel were each covered by a test.

the inventory now counts 8 implemented rows, 97 in progress and 37 planned. [u102](<feature-inventory.md>) is the eighth.

## searching assets with an expression

**assets could be filtered only by kind and scope.** the reference application has a small search language for them, and an operator or an agent can write `domain=example.com and port>8000`. the same language now runs in acedia, in a new [module](<../crates/acedia-core/src/assets_query.rs>).

- **the grammar is the reference's.** `field=value` matches when the field contains the value. `field==value` is exact. `field!=value` excludes the value and keeps the assets that have none. a field that holds a whole number also compares with `>`, `>=`, `<` and `<=`. a bare word matches any text of the asset. `and` binds tighter than `or`, and parentheses group. an expression may be 4096 characters long and 32 parentheses deep.
- **what differs.** the reference compiles an expression to a database query. acedia keeps assets in the workspace, so it evaluates the expression against each asset. nothing is weaker for it: only a known field is compared, so no expression can name a column or a table in either application. the fields are the values and attributes that acedia records.
- **two filters sit outside the expression.** the kind of an asset and the company of the task. an `or` expression whose first branch matches every asset cannot reach the assets of another company, or widen the kind. this is the rule the reference tests in three files of its own, and [tests](<../crates/acedia-core/src/assets_query.rs>) in acedia cover it too.
- **where to reach it.** the assets panel of the desktop has a **search assets** field. the agent passes a `query` to `list_assets`. `acedia assets search` does the same. an expression that breaks a rule lists nothing and names the rule.

**the gate caught a regression in the desktop.** rewriting the assets panel dropped the line that ordered the list. the identifiers of the demo assets are made anew at each launch, so the list followed the order of a map and the same build drew two different scenes. the order by kind and value is restored, and the desktop test now asserts it.

**what was observed.** [seven tests](<../crates/acedia-core/src/assets_query.rs>) cover each operator, the precedence of `and` over `or`, both exclusion rules, the scope, the bound on a result and every refusal. [a tool test](<../crates/acedia-agent/src/runtime/tests.rs>), [a command line test](<../crates/acedia-cli/tests/desk.rs>) and [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) each searched a small set of assets and saw a broken expression refused. while the field has focus, letters are text: the shortcuts of the panels do not fire.

several expectations in the first version of the tests were wrong, and the reference settled each. two bare words with no operator between them are an error. an exclusion keeps every asset that has no value for the field. a field with an operator and no value is searched as plain text. thirty-two nested parentheses pass and the thirty-third is refused.

the inventory now counts 7 implemented rows, 98 in progress and 37 planned. [u047](<feature-inventory.md>) is the seventh.

## the lessons of a closing round

**a settled task left counts and a reason, and nothing of what the work taught.** the engine had one closing round, and it ran only when a task ran out of budget. it may now write a closing note, and a task that settles on its goals gets one closing round as well.

- **the note.** in a closing round the planner may call `close_task` with a summary of at most 1200 characters and at most eight lessons of at most 400 characters each. a note that breaks a bound is refused, never cut. the note waits on the running task until the task settles, and is then kept with the outcome.
- **where it runs.** once when the budget reaches its reserve, as before, and once more before a running task settles on met goals. before a settlement the round spends only what the task has left and never more than the reserve. a task with nothing left settles without a note. a failed model call in the round still settles the task. a task that already settled is not asked again.
- **what a later task is given.** the planner of a task reads the lessons of the tasks that settled before it in the same company, at most eight. they are model-authored and may relay target text, so they are framed as data and placed first in the round, where the context limit cannot cut them away. a task of another company is not given them.
- **where a person reads it.** the tasks panel, the exported report and `acedia task outcome <task-id>` show the summary and the lessons. each marks them as the model's account of the work, not as a verified one.

**one rule changed.** a test stated that a task whose goals are met settles without another model call. a closing round needs a model, so that rule could not hold as it was. what holds now is what matters: the settlement itself never depends on the round. [the test](<../crates/acedia-agent/src/engine.rs>) was rewritten to say so. it settles the task with no model answering, and checks that a settled task is not asked again.

**what was observed.** [three engine tests](<../crates/acedia-agent/src/engine.rs>) saw a closing round write its note and keep it with the outcome, spend only what the task had left, and hand the lessons of an earlier task to a later planner inside a data boundary while a task of another company received none. [a tool test](<../crates/acedia-agent/src/runtime/tests.rs>) saw the note refused outside a closing round, refused in five ways when it broke a bound, and kept within them. [a model test](<../crates/acedia-core/src/model.rs>) covered the note on a task, the lessons of a company and an outcome stored before notes existed. the report, the tasks panel and the command were each covered by a test.

the notes come from a mock provider in every test. no real model has written one yet. the inventory keeps 6 implemented rows, 99 in progress and 37 planned. the [entry for the closing round](<feature-inventory.md#additions-beyond-upstream>) records the change.

## a scan with the real nuclei engine

**a nuclei engine is now installed on this machine, with a template set.** the nuclei stage had only ever been exercised with a local stand-in program. [one test](<../crates/acedia-runtime/src/tests/desk.rs>) now runs the installed engine for real. it is skipped when no engine is installed, so the default suite stays hermetic and the stand-in tests remain the rule.

the test takes the route of an operator: it names the engine and a template, turns capture on, starts the task and calls the tool. the template is written by the test and asks for one path of a laboratory on the loopback interface. the engine ran it, matched the marker and finished cleanly. the match was stored as third-party intelligence, never as a finding, and linked to the direction. the laboratory saw requests for that one path and no other.

**the test found a defect that would have stopped autonomous work.** the first scan was refused as if capture were off. a task received its proxy credentials only when a person asked for the proxy address, by opening the panel or running a command. a task that ran on its own with capture on had none, so every tool that needs the proxy was refused. [credentials are now created](<../crates/acedia-runtime/src/controls.rs>) when a task starts or resumes under a running proxy, and when capture starts under running tasks. [a second test](<../crates/acedia-runtime/src/tests/desk.rs>) covers both orders and runs without an engine. a paused task keeps its token but loses its scope at the proxy, so the token grants nothing until it resumes.

**one limit is now stated.** the engine never uses a proxy for a loopback address. that is a rule of its own runtime, and the reference application hands the proxy over in the same way. so a scan of a target on the same machine is contacted directly and leaves no recorded traffic. requests to other hosts pass through the recording proxy. the test asserts this, and the guide and the inventory say it.

the inventory keeps 6 implemented rows, 99 in progress and 37 planned. the [nuclei addition](<feature-inventory.md#additions-beyond-upstream>) records the real run and the limit.

## what a worker is given

**a worker started with whole bodies and no bound.** `task_brief` listed the goals and hints of a task with their full text, and nothing about the other directions of the task. `get_intent_context` required a direction and returned the whole body of every node it derived from. both now follow the reference application: bounded, and framed as data because a summary can carry text that came from a target.

- **the brief.** it lists the open goals, the directions that are open, waiting or held with the worker that holds each one, the hypotheses still being tested, the five newest facts, the five newest findings and the hints. a finished direction is not listed. every line is at most 160 characters. a worker coordinates with it instead of reading the graph or the traces of other workers.
- **the context of a direction.** it lists the evidence the direction was given, newest first, sixteen to a page. each reference has a summary of at most 200 characters, and the whole node is read through `node_detail`. a worker pages with `before` and may ask for up to fifty. the direction assigned to the caller is the default, so the engine gives every worker this context when it starts.
- **refusals.** a caller with no direction of its own must name one. a direction of another task is not read. a page size outside 1 to 50 and a cursor that names no reference are refused with their reasons.

**what was observed.** [one test](<../crates/acedia-agent/src/runtime/tests.rs>) gave a task a goal with a body of 600 characters, a claimed direction with a holder, a held direction, a finished one, seven facts and a finding. the brief cut the goal to its limit, named the holder, left out the finished direction and listed the five newest facts newest first. [a second test](<../crates/acedia-agent/src/runtime/tests.rs>) gave a direction six sources and paged through them four and two, then saw each refusal.

**what the brief does not list.** the reference includes the host mutation leases of a task and its capability lists. acedia has neither host leases nor capability nodes, so the brief lists neither. each of those is followed as its own row, and [u042](<feature-inventory.md>) stays in progress and says so.

one record was corrected. the row for replaying an exchange named the absence of an agent tool as a gap. the reference drives a replay from its operator interface alone and has no such tool, so acedia matches it there.

## replaying a recorded exchange

a recorded exchange could be sent again only as it was, through a client built for that one call. four header names were skipped, nothing bounded the request or the answer, and no operator, command or tool could reach the function. only a test called it. the [replay module](<../crates/acedia-net/src/replay.rs>) now follows the reference application.

- **an operator can edit the request.** the method, the address, the headers and the body can be changed. a part that is left out keeps its recorded value.
- **the request is checked before anything is sent.** the method must be set and cannot be `connect`. the address must be absolute http or https, with a host and without user information. the body may be at most 8 mib, and there may be at most 200 headers. a header name must be valid and a header value may not contain a line break. a protocol upgrade is refused. a `host` header may only repeat the host of the address, because another host would contact or record a different machine than the address names.
- **what is not sent.** headers that describe one hop, framing the transport computes again such as `content-length`, and any header named in `connection`. redirects are not followed, no cookie is kept and compression is not negotiated, so the request goes out as it was edited. an answer over 2 mib is cut and stored as incomplete.
- **one gate for every request.** the first version of this work checked the scope of the task on its own. it was replaced: a replay now goes through the [scoped client](<../crates/acedia-net/src/http_client.rs>), which checks authorization, scope, the target gate, the resolved addresses and the pin of the host exactly as it does for an agent's request. a refused replay opens no connection.
- **where to reach it.** the traffic panel has a **replay** button for the selected exchange. the request runs on its own thread, so the window keeps drawing. `acedia task replay` does the same with optional `--method`, `--url`, `--header` and `--body`. each replay is stored under the exchange it came from and has an audit row.

**what was observed.** [five tests](<../crates/acedia-net/src/replay.rs>) cover each rule of the preparation. [the loopback test](<../crates/acedia-net/tests/local_lab.rs>) replayed an edited request against the local laboratory and saw its framing headers left out, a redirect not followed and a long answer cut. [a runtime test](<../crates/acedia-runtime/src/tests/desk.rs>), [a command line test](<../crates/acedia-cli/tests/desk.rs>) and [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) each sent a replay to a loopback listener and saw what arrived. each then asked for a target outside every rule and saw nothing sent.

four things were caught by tests during this work. the command treated the rewrite flag on its own as no edit, and sent the request instead of refusing it. the replay button carried the id of the first row of the list, not of the exchange the operator had selected. it read that row before the panel's check for an empty list. and three times a test named a target as outside the scope when a rule of the task or its company allowed it. each test was corrected to use a name under a reserved domain, which no rule allows and which could not resolve if the gate failed.

**what is still different from the reference.** a replay is sent directly and recorded in the traffic book. it does not pass the capture proxy, so the proxy's rewrite rules are never applied to it: there is no nonce that bypasses them, and a request for the rules to be applied is refused with that reason. no agent tool requests a replay. [u063](<feature-inventory.md>) stays in progress and records this.

## the proof of a cors claim

a finding whose class names cors was never verified. the assessment stopped at `a separate header assessment is required`, whatever the evidence held, and only a negative test covered it. the [cors module](<../crates/acedia-core/src/cors.rs>) now proves such a claim from the stored headers of each exchange bound as proof, with the rules of the reference application.

- **the request origin.** it must be the only origin header, and it must be written as a browser writes it: lowercase, a canonical address, and no default port. `https://example.com`, `http://127.0.0.1:8080` and the opaque `null` pass. `https://example.com:443`, `http://0x7f.1` and `HTTPS://Example.com` do not, because a browser never sends them. a hand-written header cannot stand in for a browser's.
- **the response.** exactly one allow-origin header, never empty. a wildcard may not be combined with credentials. any other allowed origin must equal the requesting origin exactly.
- **one failed exchange fails the claim.** the finding then reads `unverified`, and its assessment line names the rule that broke. the quotes of the finding must still be found in the stored response bodies.

**what was observed.** [five tests](<../crates/acedia-core/src/cors.rs>) cover the origin, the allowed origin, repeated and missing headers, the wildcard with credentials and the class. [a core test](<../crates/acedia-core/src/evidence.rs>) verified a claim from stored headers and failed it six ways, each with its reason, and saw a finding of another class judged by its quote alone. [a tool test](<../crates/acedia-agent/src/runtime/evidence_tests.rs>) reported a cors finding against a captured exchange whose response echoed the browser origin and saw it verified. it then bound a second exchange that allowed another origin: the finding lost its verified status with the reason, and a goal could not be settled on it.

one fault was caught by its own test during the port. an origin with no scheme, such as `example.com`, was accepted where the reference refuses it. the tests of the other rules passed on the first run.

the inventory now counts 6 implemented rows, 99 in progress and 37 planned. [u126](<feature-inventory.md>) is the sixth.

## the chain of models, its priorities and its breakers

the [model pool](<../crates/acedia-llm/src/pool.rs>) now follows the reference application when a task tries its chain. the pool stays a library of its own: the rules live in `acedia-llm` and the application only stores what the pool hands it.

- **the order of a chain.** the profile bound to a direction comes first and outranks every priority. the rest follow by priority, highest first, and profiles of the same priority take turns going first. a priority and a context window in tokens are part of a profile. the profile form has both, and so does `acedia llm add`.
- **what is left out.** a profile whose breaker is open is not tried. neither is one whose context window cannot hold the request, which is sized from its text, its tools and its answer budget. when every profile is left out, the first of the chain is tried anyway rather than stalling the task.
- **when the next profile is tried.** a rate limit, a server error, a failed connection, a revoked key, exhausted credit and a missing model move the request on. a request that is malformed is returned as it is, because it would fail the same way everywhere. a content refusal moves on, since another model may accept the request, and does not count against the profile that refused.
- **the breaker.** three transient failures in a row open it, and a deterministic failure opens it at once. the first trip cools for a minute, the second for five minutes and every later one for half an hour. a success closes it. after a window ends, one failed probe does not open it again: that takes three failures, as before. the state is stored with the application home, so a cooling-off window survives a restart.
- **what an operator can change.** **recover now** closes the breaker of one profile, and `acedia llm recover` does the same. `acedia settings breakers` sets how many transient failures open a breaker and whether one fixed window replaces the ladder. the setting is stored with an audit row and applies after a restart.

**what was observed.** [twelve tests](<../crates/acedia-llm/src/pool.rs>) cover each rule of the pool against a local mock. [a runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) opened a breaker and a policy, reopened the home and read both back, then recovered the profile and saw the closed state kept. [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) saved a priority and a window, saw them kept through an edit, saw a value that is not a number refused in the form, and recovered a cooling profile from its button. [a command line test](<../crates/acedia-cli/tests/desk.rs>) set and reloaded the policy and refused an impossible one.

two things in that work are worth keeping. the first port of the tests expected one failed probe to open a breaker again and expected the head of a chain to lose its place to a priority. both were wrong, and the reference agrees with the code. one rule of the reference has no case here: acedia has no streaming completion, so nothing yet has to guard a request that has already delivered output. the [inventory row](<feature-inventory.md>) records that a streaming call must keep it.

the inventory now counts 5 implemented rows, 100 in progress and 37 planned. [u099](<feature-inventory.md>) is the fifth.

## allowing a command once or for good

**a pending command could not be allowed from the desktop at all.** the store made only scope requests and questions reviewable. for a command the approvals panel showed `input withheld`, and every allow was refused. a command is what an operator must see in order to allow it, so it is now shown in full. it is withheld, and cannot be allowed, when it is longer than 2048 characters, holds a control character, or contains a word that suggests a credential. such a command is rephrased, not approved unread. a [model test](<../crates/acedia-core/src/model.rs>) covers both sides.

the text of a command is held in the desktop only while its own task is selected. a [desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) selects a second task and sees the first task's command leave the state. an existing guard that no private input enters the request views caught this: a command of another task had been held, and the rule above is the fix.

**"always allow" for a pending command** is the second half. the rule is derived from the reviewed command, as in the reference application: the program and its subcommands, from the same fixed table. `git log --oneline` yields the rule `git log`. a pipeline, a list, a redirection, a wrapper program, an expansion or a flag before a subcommand yields no rule, and the reason is shown with the request. the rule is stored, then the request is allowed, so the same command needs no new request. a refused command stays pending and can still be allowed once or denied.

- **the denylist is now identical to the reference.** a program-by-program comparison found four names the earlier port had left out: `.`, `mapfile`, `script` and `trap`. each can run or capture commands. all 189 names are refused whatever their arguments, and no stored rule can extend the list. the command line's typed rules use the same check.
- **what was observed.** [three tests](<../crates/acedia-core/src/guard.rs>) of the prefix table, of the commands that yield no rule, and of the refusal with its reason. [a runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) saw a rule derived and stored, the request allowed, the same command run again without a request, and three refusals that stored nothing. [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) pressed the button for both cases.

the inventory now counts 4 implemented rows, 101 in progress and 37 planned. [u076](<feature-inventory.md>) is the fourth.

## the risk of a pending request, and an honest inventory

**twenty-nine rows of the inventory looked complete and were not.** they carried no recorded gap, so the list of unfinished work understated it. each one was read against its contract this round. none was complete: they include accounts and login, the live event stream, user-defined tools, the knowledge base, the asset query language, traffic archives, the browser extension and request pacing. every row that is not implemented now records what is missing.

one row is now complete. the risk of a pending request is scored by the same tables, weights and thresholds as the reference application, in a new [risk module](<../crates/acedia-core/src/risk.rs>).

- **what changed.** the earlier score was an approximation with other weights and no reasons: `rm` added 40 and `sudo` 55. a destructive command now reaches high on its own, a privilege change or a read of secrets adds 40, a known scanner 30, and a plain file write 15. a write to a sensitive path is high. an unknown tool, an mcp tool and unreadable input are never shown as low.
- **scored again when read.** the old number was fixed when a request was created. the approvals panel, the command line listing and the stored request now compute the report again from what the request holds, so an old request is scored by the rules of the build reading it. the number kept at creation agrees with it and is not relied on.
- **requests that are not tool calls.** a scope request is always medium, because it adds a target the agent may contact. a question to the operator is low.
- **what was observed.** [six tests](<../crates/acedia-core/src/risk.rs>) of the tables, thresholds, cap and ordering. a stored request with an old number of 0 reads as high. [a worker test](<../crates/acedia-agent/src/runtime/tests.rs>) saw three refused commands stored with the score of their signals, and [a desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) saw the level and the reasons in the approvals panel without changing the stored requests. the command line listing gained the risk line.

three things in that work corrected the tests rather than the code. a program that is not installed is refused before any request exists, so the scanner case uses an installed program with a scanner name as an argument. `sudo` given as an argument to `echo` is still a privilege signal under the reference rules. and a hand-made request cannot be saved, because the store keeps the approval history.

the inventory now counts 3 implemented rows, 102 in progress and 37 planned. [u083](<feature-inventory.md>) is the third. no other row changed status.

## a waiting direction without a request

a direction can wait for an answer when the request that held it can no longer be confirmed, for example after an older home was imported. such a direction could never be answered and could not be cancelled. because a waiting direction keeps its task from settling, it also kept the task running for good.

- **the rule.** an operator may cancel a direction that waits only when no request for it can be confirmed. nothing is inferred for it and it is never run again. a direction whose question can still be answered is refused there and answered in [review](<installation.md#reviewing-operator-requests>) instead. a [runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) reproduced a task whose goals were all met and which stayed running on one such direction, cancelled it, and saw the task settle on the next round. a second test asked the operator through a real request, saw the cancellation refused, and saw the denial in review cancel the direction.
- **where.** the approvals panel lists the direction under pending as a *waiting direction without a request* with a **cancel direction** button. `acedia task direction <task-id> <intent-id> --cancel` does the same. the main agent tool `cancel_intent` follows the same rule. a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) saw the direction listed for one task and not for another, and cancelled it.

this is the review-only recovery the earlier checkpoints asked for. it does not requeue an uncorrelated intent, answer a question on the operator's behalf, or touch a request that can still be decided. a request whose hold is missing stays read only in the history of the approvals panel.

## a real conversation with the main agent

the chat panel said that chat was unavailable. it now holds a real conversation between the operator and the main agent of the selected task.

- **the exchange.** the operator's message is the instruction for one turn. the main agent answers from what the work recorded: the goals, the findings, the hypotheses and the worker traces. while the task runs it may also call twelve fixed tools: seven that read the task and `add_intent`, `pause_intent`, `cancel_intent` and `set_constraints`. a task that is not running is answered from its recorded state with no tool at all. [two engine tests](<../crates/acedia-agent/src/engine.rs>) watched it read the goals and answer, queue a direction the operator asked for, and answer an idle task with an empty tool list.
- **what it cannot do.** a conversation cannot change the goals of the task, widen its scope, contact a target, report a finding or prove a goal. those tools are left out of its set on purpose, and its prompt names the limit. the planner and worker roles keep their own tools.
- **storage.** both sides of each exchange are stored with the task and survive a restart. the last 200 messages of a task are kept and older ones are dropped. each exchange spends from the task budget and appears in the activity log as one line with its turn and token count, never with its text. a failed model call leaves the operator's message stored and reports the failure.
- **the interface never waits on a model call.** the message is handed to the engine's thread through a channel in the [session engine](<../crates/acedia-runtime/src/engine_loop.rs>), and the answer arrives with the next refresh. sending turns the engine on when it is off. a message that is still unanswered when the engine stops is reported, not dropped silently. a [runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) and a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) sent a message and saw the answer arrive without another click.
- **the cli.** `acedia task chat <task-id> --text "..."` prints one answer.

writing the channel introduced a fault that the existing engine loop tests caught at once: draining a fixed range from an empty queue panicked the engine thread. it drains what is queued, up to four requests per tick, and those tests pass again.

the sample conversation in the [fixture scene](<../results/ui_snapshots/dark.png>) is now labelled as a sample from the fixture scene. an earlier test expected a live view to say that chat is unavailable. it still checks that no fixture transcript reaches a live view, and now expects the empty state of a real conversation.

**the sealed workspace document gained a conversation list.** an earlier build refuses a home saved by this one with a protection error, as it does for the fields earlier checkpoints added. back up the stopped application and its key before opening an existing home.

there is no streaming reply: the answer appears when it is complete. there are no chat triggers, no conversation list across tasks and no transcript of planner and worker turns. the exchange was observed with a mock provider only.

## the hypothesis routing checked against the reference

the objective names [solve-anything](https://github.com/mitige/solve-anything) as the reference for the hypothesis tree, to be used if that implementation was done wrong. this round compared the two instead of assuming they agreed. the evidence update and the constants match: verbal updates are damped by 0.55, an unverified update below 0.08 counts as flat, two flat updates stall a branch, overlap above 0.36 marks a duplicate, and a blocked goal splits three ways. the routing did not match in three places, and all three are corrected in the [hypothesis module](<../crates/acedia-core/src/hypothesis.rs>).

- **when to abstain.** the reference abstains on a nearly spent budget only while the best belief is below 0.75. acedia abstained whenever no hypothesis was supported, which needs a belief of 0.95 with verified evidence. so acedia gave up where the reference keeps working, for example with one firm but unverified belief at 0.80. it now abstains only below 0.75.
- **when to verify.** the route verifies first only when two or more strong beliefs have no verified evidence. acedia did so for a single one. one strong belief without proof is ordinary: it is what a direction tests. two together suggest the model is rewarding its own claims.
- **a missing route.** belief split almost evenly between hypotheses asks a human to choose. the route is added: with at least two active hypotheses, belief entropy of 0.88 or more and a gap below 0.14 between the two strongest beliefs. entropy is the shannon entropy of the beliefs, divided by its largest possible value for that many hypotheses.

the order of the routes is unchanged otherwise: budget, a waiting operator request, a stalled branch, unverified beliefs, duplicated branches, then an even split. a [test](<../crates/acedia-core/src/hypothesis.rs>) built two equal claims and saw the split route, then attached verified evidence to one and saw the route return to acting, and that a nearly spent budget with that firm belief keeps working. writing it showed the precedence at work: two claims worded almost alike were sent to verification as duplicates before the split was considered, so the test uses claims that differ.

nothing else in the workspace depended on the old thresholds: all 392 tests passed with only the two new ones added. the planner already stops opening directions on an abstain route and asks one question on an ask-human route.

several parts of the reference are not ported and are listed as missing in the [inventory](<feature-inventory.md#unfinished-behavior>): stale evidence, barrier hits, context pollution, a bad latent basin, the struggle score, barrier rules, portfolio selection over strategies, and a question-ticket workflow. acedia's routing also has one route the reference does not: a waiting operator request asks a human before anything else but the budget.

## pause, resume and cancel a direction

an operator could add a direction but not take one back. an intent added by mistake ran anyway, and one to hold back could only be left alone. the agent tools `pause_intent` and `cancel_intent` were registered without a handler.

- **a paused direction.** a direction has a new state, `paused`. the engine does not claim a paused direction, and the planner does not open the same direction again while it is paused. it is resumed by hand: nothing schedules a resume.
- **from the desktop.** the exploration panel lists the open directions of the selected task, at most eight, each with **pause** or **resume** and **cancel**. a refused action states its reason beside the buttons. a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) held a direction back, saw it listed as paused, resumed it and cancelled it.
- **from the cli.** `acedia task direction <task-id> <intent-id> --pause`, `--resume` or `--cancel`. exactly one choice is accepted.
- **by the main agent.** `pause_intent` and `cancel_intent` now have [handlers](<../crates/acedia-agent/src/runtime/write.rs>). a worker is not bound to them. a running or waiting direction keeps its claim and cannot be paused: that work is stopped with `kill_work`, which also accepts a paused direction. a [tool test](<../crates/acedia-agent/src/runtime/tests.rs>) checked each refusal and that a repeated pause or cancel changes nothing.
- **what holds.** a direction must belong to the reviewed task. [one runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) refused a direction of another task, stepped a task without the engine claiming the held direction, and found the state kept across two reopens of the home.

**the sealed workspace document can now contain the state `paused`.** an earlier build refuses a home saved with it, with a protection error, as it does for the fields earlier checkpoints added. back up the stopped application and its key before opening an existing home.

the main agent role that owns these tools upstream does not run in this build. its tools work when called, and nothing calls them yet. a direction that waits for an operator answer is released through the approvals panel, not from this list.

## a stored outcome, chain order and recorded health

the outcome of a settled task was only a workspace event. it is now also a record stored with the workspace.

- **the record.** when a task settles on met goals or on its budget, the engine stores one [outcome](<../crates/acedia-core/src/model.rs>) with the phase, the reason, the goals met and open, the directions done, failed and cancelled, the findings and how many are verified, the facts, and the tokens and turns spent. a task keeps every settlement it has had, newest last. the figures are the engine's own count. a [runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) settled a task on its budget, reopened the home and found the record still there.
- **where it shows.** the tasks panel lists the figures for a settled task. an exported task report has an outcome section with the newest settlement and the number of settlements. the json export carries the record and the count. a [report test](<../crates/acedia-integrations/src/reports.rs>) checked every line, that a second settlement replaces the first in the section while both are counted, and that a task with no settlement has no section.

the model chain of a task can be reordered. **up** and **down** move a profile one step, and the first and last entries cannot move past their ends. each entry shows its recorded health: a profile that failed three times running is skipped for thirty seconds and the next one is tried, and a profile that has not been called says so instead of a guess. that failover was already in the pool. the order an operator sets is the only rank: nothing is scored or prioritised. a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) bound two profiles, moved one down and back up, and saw that the first entry could not move further up.

**the sealed workspace document gained a field.** a home saved by this build carries the outcome list. an earlier build refuses that document with a protection error even with the correct key, as it does for the other fields earlier checkpoints added. back up the stopped application and its key before opening an existing home, as described at the top of this file.

the outcome has no lessons or skill gaps, and nothing writes a narrative summary: the record is counts and a reason. there is no ranking of profiles beyond the order set by hand.

## new goals, reopening a settled task and a recorded outcome

a settled task used to stay closed for good, and an objective could only be given when a task was created. a task that ran out of budget ended with no record of what it had established.

- **a new goal.** **add goal** in the exploration panel takes one statement of at most 500 characters for the selected task. the panel lists every goal of the task with its state. existing goals stay as they are: a met one remains met. the [runtime](<../crates/acedia-runtime/src/edits.rs>) checks the text again and commits the goal with the audit of the save.
- **reopening.** **reopen** returns a done or timed-out task to ready, and **start** runs it again. it needs an open goal and enough budget left to start a worker. a task that ran out of budget must have its budget raised first. the reason a task ended is kept in the activity and cleared from the task. a hold from receipt recovery still blocks it. [one runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) settled a task on its budget, saw reopening refused twice, raised the budget and reopened, then started the task and reopened the home.
- **a recorded outcome.** when a task settles on met goals or on its budget, the engine writes one workspace event with the reason, the goals met and open, the directions done, failed and cancelled, the findings and how many are verified, the facts, and the tokens and turns spent. the logs panel and an exported task report both carry it. the tasks panel shows the reason as the task's outcome until it is reopened.

a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) saw the outcome of a settled task, was refused a reopening without a goal, typed a goal in the exploration panel and saw it listed, then reopened and started the task. `acedia task goal` and `acedia task reopen` do the same from the cli. no provider was contacted.

one test from the nuclei stage was timing dependent and failed during the first installation attempt of this round. its stand-in scanner wrote 65 mib under a five-second limit and exceeded it under the installer's load, so the scan was marked incomplete. the test now creates the same oversized output as a sparse file, which takes no measurable time.

the outcome of a settled task is now a stored record with a report section. lessons, skill gaps and a narrative summary are still missing. a goal added by the operator is not decomposed, and reopening does not repeat a direction that was done or cancelled: the planner plans for the new goal from the graph as it stands.

## settlement on met goals, profile editing and task model chains

a task used to end only when its budget ran out. one whose goals were all met kept running, and the planner was asked again on every round until the engine left it alone as idle.

- **settlement.** when a task has at least one met goal, no open goal, and no intent that a worker is still running or that waits for an operator answer, the engine ends it. the directions that are no longer needed are cancelled and the phase becomes `done`, with the reason kept on the task. a goal that was replaced counts for nothing. a task with no goal, or with a goal still open, keeps running. [two engine tests](<../crates/acedia-agent/src/engine.rs>) settled a task with no model call, cancelled its queued direction, and kept a task running while a worker or an operator answer was pending.
- **profiles.** **edit** reopens the models form on a saved profile with its id, model, base url and key reference. the id cannot change, because tasks name a profile by it. an edit replaces only the profile the form was opened on: a change made by another process in between is refused and the form stays open. **remove** deletes a profile that no task names. both write their audit row in the same database transaction as the change. `acedia llm remove` does the same.
- **model chains.** the agents panel shows the chain of the selected task in the order it is tried. a saved profile can be added to it, an entry can be removed, and rotation can be switched on or off. a new task still takes the first saved profile. a task with no profile reports that instead of guessing a model. `acedia task models <task-id> --profile <id> [--rotate]` does the same.

a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) added a profile, bound it to a task, saw its removal refused while the task named it, edited it through the prefilled form and removed it once unassigned. a [runtime test](<../crates/acedia-runtime/src/tests/desk.rs>) checked the stale-copy refusal, the rename refusal, the removal refusal and the audit rows across a reopen. no provider was contacted.

three limits remain. a settled task cannot be reopened or given a new goal from the desktop. settlement records no outcome, lessons or report. and a chain has no priority, health-based failover or per-role assignment. the simulated typing in the pointer tests can drop a final keystroke, so that test reads the saved model id instead of asserting the typed one.

## scope rules, budget control and the closing round

three gaps from the previous checkpoint are closed. each one was reached from the desktop and the cli through the shared runtime.

- **scope rules.** the scope form offers **allow** or **deny**. an allow rule that would match every host is still refused. a deny rule may match every host, which stops all work on the task. the tasks panel lists every rule with a remove button. an allow rule is removed at once, which only narrows the task. removing a deny rule can widen it, so the first click only asks and a second click confirms. a rule change now reaches the recording proxy of a running task at once; before this round the proxy kept the previous scope until something else refreshed it.
- **budget.** the task form takes an optional token budget, with one turn allowed per 500 tokens. **change budget** edits the token and turn budget of the selected task and keeps what was spent. the accepted range is 100,000 to 2,000,000,000 tokens and 100 to 2,000,000 turns. zero is refused because it would mean unlimited. a figure below the reserve is refused because it would end the task at once.
- **closing round.** when the remaining budget reaches the reserve, the engine starts no further worker. the task gets one closing round in which the planner may only read, record facts and close or leave open hypotheses. it cannot open a direction or report a finding. the task then settles with the phase `timeout`. a failed model call in that round still settles the task, and the round is not repeated. before this round a spent budget cut the task off with no record of what it had established.

a [pointer test](<../crates/acedia-ui/src/host/selection_tests.rs>) typed a deny rule, confirmed its removal, removed an allow rule without a confirmation, set a budget and saw a budget below the minimum refused. writing that test found a defect in the new form: the budget field was not part of the shared check that keeps single-key shortcuts quiet while a field has focus, so typing `t`, `h` or `l` there would have switched the theme, hidden the panels or changed the panel lock. it is included now and the test types those letters.

two limits of these checks are deliberate. a running task's review stays valid while it makes progress, so a scope change does not make a queued pause stale. a repeated removal is refused instead, because it names an exact rule the task no longer has. and the closing round was observed with a mock provider only. there is still no endgame settlement, no outcome and no lessons step.

## desktop task and intent forms, session engine and nuclei stage

`new task` created an empty draft that could never be started, and `add intent` queued a placeholder that asked the worker to define an action. [rune pointer tests](<../crates/acedia-ui/src/host/selection_tests.rs>) now type a title, a company and authorized hosts into the [task form](<../results/ui_snapshots/taskform.png>), and a summary with details into the [intent form](<../results/ui_snapshots/intentform.png>). the [runtime](<../crates/acedia-runtime/src/edits.rs>) commits both.

- a new task is created ready and authorized. an optional objective becomes its first goal and every exact host rule becomes a company asset. it receives the first saved model profile and a bounded default budget of 2,000,000 tokens and 4,000 turns. urls, ports, credentials, paths and a rule that matches every host are refused by the form and again by the runtime. a task target stays valid while a task makes progress, so a constraint edit does not make a queued intent stale. a retitled task does.
- an operator intent keeps its text. a [mock worker](<../crates/acedia-runtime/src/tests/desk.rs>) received the summary and details as its task without the untrusted framing that surrounds target data. an open intent with the same summary is refused. `add scope` adds one allow rule to the selected task and writes a workspace event. the asset sync button had no implementation and was removed.
- the forms stay open with their text when the runtime refuses, and show the reason in the form. a selection change closes an intent or scope form opened for the previous task and cancels what it queued, even after switching back. typing in any field no longer fires the theme, panel or workspace shortcuts. a shell built for an embedder keeps the background engine suspended until it asks otherwise.
- the desktop has a [session engine](<../crates/acedia-runtime/src/engine_loop.rs>). starting a task turns it on, and **run engine** and **stop engine** switch it. it steps every running task on one thread and refreshes the panels. a reopened desktop calls no model until a task is started or the engine is run. a [desktop test](<../crates/acedia-ui/src/host/selection_tests.rs>) opened no request, started a task, waited for the worker's fact and stopped the engine.
- the engine leaves a task alone and names the reason after three rounds that added nothing or three failed steps. the operator adds a direction, or stops and runs the engine again. stopping never waits for a step inside a model call, and a replacement loop waits for the previous one to finish. this is one thread per desktop session, not a cross-process lease.

two engine defects surfaced while testing the unattended loop and are fixed with their own tests. `advance` never checked the task budget, so a running task could plan without end. a spent budget now settles the task before another planner round. a failed model call left its intent claimed for the whole 30-minute claim deadline, so every later round saw running work, planned nothing and reported success. the claim is now released for a later round.

the [nuclei stage](<../crates/acedia-agent/src/runtime/nuclei.rs>) is the `nuclei_scan` tool. it is an acedia addition with no upstream row. each missing capability is named before a target is read: the execution backend, the configured program and templates, the capture listener. it scans only targets an allow rule of the task names and no deny rule blocks, at most 64 per run, in one process. requests pass through the task's recording proxy. the scan runs without dos and fuzz templates, without an update check and without an out-of-band callback server. acedia never downloads the program or its templates.

- targets are lowercased and deduplicated. a target covered by a completed scan with the same template selection within a day is skipped unless the agent asks for a rescan, so a large asset list is scanned in successive batches. a clean target gets a `no_issue_found` coverage entry and leaves the planner's untested list. a match stays open as a follow-up.
- matches enter the existing `nuclei-jsonl` [ingest](<../crates/acedia-agent/src/runtime/ingest.rs>) as third-party intelligence. that ingest had a gap: a scanner match yields no asset, so its host was never scope-checked and every match was listed. a match on a host outside the task is now counted and kept out of the fact.
- a failed or timed-out scan, or output above 64 mib, proves nothing: it records no clean target. an operator deny rule can stop the scanner.
- nine [tests](<../crates/acedia-agent/src/runtime/nuclei_tests.rs>) used a local script in place of nuclei. no real nuclei installation and no real target were used. a scanner match is never a finding. the worker still has to prove it with a recorded request.

agent commands still run nowhere until an operator selects the **local development** backend in settings or with `acedia settings execution`. that backend is not a sandbox. the nuclei paths are set in settings or with `acedia settings nuclei`. both decisions are stored with an audit row and reloaded. the cli gained `task intent`, `task scope`, an `--objective` for `task new` and the `settings` commands. one [cli fixture](<../crates/acedia-cli/tests/desk.rs>) covered them without a provider.

the tools panel now lists what the running registry binds to each role and what has no handler. the agents, settings and integrations panels show stored state in place of example rows. the request pacing buttons had no handler and were replaced by the fact that pacing is off in this build. see [operator instructions](<installation.md#creating-a-task-with-its-targets>).

## desktop profiles and report citations

`add profile` was a button without a handler. `test profiles` wrote a note without testing anything. the [models panel](<../results/ui_snapshots/models.png>) now opens a [rune form](<../results/ui_snapshots/profile.png>). the offline check reads local settings and compares them with the current pool. it does not resolve a key, test connectivity or discover models. the panel no longer claims a hardcoded default.

- [pointer and keyboard tests](<../crates/acedia-ui/src/host/selection_tests.rs#L850-L945>) entered a case-sensitive model, path and environment reference. the profile survived a fresh runtime open. typing `t`, `h` and `l` did not trigger workspace shortcuts. an inline key stayed masked and never entered the queue. cancelling a queued save or changing the provider before polling prevented publication.
- [storage](<../crates/acedia-core/src/store.rs#L455-L483>) inserts the settings and an id-only audit in the same sqlite transaction. the [runtime tests](<../crates/acedia-runtime/src/profiles.rs>) refused a stale duplicate, rolled back an ignored audit and rejected ambiguous endpoints. the desktop updates its pool only after commit. this is a create operation, not the pinned application's full settings editor. the existing cli can still overwrite profiles. [operator instructions](<installation.md#adding-a-model-profile>) explain storage, supported formats and task assignment limits.
- [citation review](<../crates/acedia-cli/src/citations.rs>) reads selected fields in existing nuclei jsonl and sarif reports without opening the workspace. [fixtures](<../crates/acedia-cli/tests/citations.rs>) cover duplicate ids, ignored free text, invalid reports, withheld private strings and the combined size limit. the counts are unverified citations, not findings. there is no template execution, external search or automated scanner here. see [limits and examples](<installation.md#counting-citations-in-existing-reports>).

## stored finding reports

a [mock worker](<../crates/acedia-runtime/src/tests/finding_reports.rs#L101-L179>) wrote a report with 8,000 two-byte characters. after restart a planner replaced it. a second restart showed only the new text, no report claims, a proof level of zero and the original `fixed` disposition. the two successful receipts named the node without copying either report or its claims. the test checked the subsequent model requests, traces, activities, audits, database and wal for the fixture strings. this does not filter arbitrary free text a model might also produce.

- the [report handler](<../crates/acedia-agent/src/runtime/report.rs>) takes the **finding node id** in `finding_id`, as in the pinned `server/orchestration.go`. traffic tools and [single-finding export](<installation.md#exporting-a-single-finding>) use the **standalone finding id**. the owner must match the running task. a worker must still hold the claim after the evidence read. the default limit is 64 kib for the whole argument object, with at most 20 quotes. catalog defaults cannot supply missing text, versions or proof.
- [binding and freshness tests](<../crates/acedia-agent/src/runtime/report_tests.rs>) cover a conflicting version, omission before and after the first binding, duplicate appends, a later matching response, a corrupt blob, revoked claims, ambiguous ids and a clear. new evidence ages the report even if the quotes now match. a conflicting version refuses the write. an omitted version stores 0 before the first binding and -1 afterwards. a nonempty report with a version mismatch is stale. the new assessment uses the report claims, never the original quotes as a fallback after an update.
- [two independent writers](<../crates/acedia-runtime/src/tests/finding_reports.rs#L215-L305>) produced one committed revision and one successful receipt. 32 additional race runs passed. the shared runtime commits the whole candidate workspace, including the report, assessment and update audit, before the separate receipt. the pinned writer records verification separately. here a failed update audit leaves both the previous report and its assessment untouched. an unreadable proof still allows the report with `not assessed`. [receipt recovery](<../crates/acedia-runtime/src/tests/finding_reports.rs#L439-L476>) left one report update and one receipt across two reopens without calling the model again.
- the [authenticated format](<../crates/acedia-core/src/store.rs#L770-L838>) prevents the previous schema-3 writer from silently dropping fields it does not understand. before reinstalling, the previously installed binary read a paused v1 fixture, then refused the same home after a report save and again after a clear. the new release read all three states. the database schema stayed at 3. downgrading the marker alone fails authentication.
- the [renderer](<../crates/acedia-integrations/src/reports.rs#L41-L145>) warns before stale detail. task markdown clips trimmed detail at 8 kib per finding, respects character boundaries and closes unmatched backtick and tilde fences. single-finding markdown has no inline cap or task timeline. neither file lists the report claims separately. both are **plaintext**. the [findings scene](<../results/ui_snapshots/reports.png>) shows standalone ids, triage, assessment and freshness. [desktop tests](<../crates/acedia-ui/src/host/selection_tests.rs#L305-L464>) distinguish identical titles, preserve hidden fields on save and refuse a queued export after a switch or same-version replacement. [runtime tests](<../crates/acedia-runtime/src/tests/finding_reports.rs#L337-L437>) also refused a changed private claim, an unsaved tail and a damaged marker without replacing the prior file.

## task selection and reports

[rune pointer tests](<../crates/acedia-ui/src/host/selection_tests.rs>) reproduced a start click moving to another ready task with the same title. pause, resume, draft creation and export had similar failures. switching tasks now cancels queued edits, even after switching back. the runtime rechecks the [task and company](<../crates/acedia-core/src/model.rs#L967-L1041>) under the workspace lock. a later pause invalidates a queued resume even if both pauses have the same timestamp. budget progress on a running task does not invalidate a pause.

- two [independent runtimes](<../crates/acedia-runtime/src/tests/controls.rs#L12-L110>) reopened a paused task and tried to resume it at once. one committed, the other got a revision conflict. all 32 additional runs passed. when sqlite ignored the pause audit, the runtime kept the task paused locally, removed its local scope and reported that the pause was not saved. the durable task remained running until an explicit save. this does not stop work in a different process.
- `task report` and [reports](<../results/ui_snapshots/approvals.png>) now publish one task's markdown from a current sealed save. a [sqlite writer reservation](<../crates/acedia-core/src/store.rs#L405-L432>) excludes competing saves during publication. [tests](<../crates/acedia-runtime/src/tests/reports.rs>) preserved the previous file across stale, unsaved and corrupt inputs. the [unix publisher](<../crates/acedia-runtime/src/reports.rs>) refuses linked destinations and shared directories. the new report is **plaintext**, outside the task workspace. earlier copies stay where they were. see [operator instructions](<installation.md#exporting-a-task-report>).
- the [renderer](<../crates/acedia-integrations/src/reports.rs>) orders findings by severity, with info and unknown last. task markdown counts findings marked `false_positive` rather than listing them. fixed findings stay visible. a machine assessment alone cannot dismiss a row. csv and json retain dismissed entries. the csv tests caught the wrong status spelling and cells that a spreadsheet could evaluate as formulas despite the quotes.
- desktop startup used to copy urls and response previews across tasks. the [traffic panel](<../results/ui_snapshots/findings.png>) now loads only [metadata](<../crates/acedia-net/src/traffic.rs#L966-L990>) from the local capture book. a 450-record fixture checked that filtering precedes the 200-row limit. refresh keeps a clicked exchange only if it still appears in the list. [live views](<../crates/acedia-ui/src/host/selection_tests.rs#L642-L769>) omit the demo conversation and offer no replay button. the runtime still opens the capture store. the change limits the desktop copy, not the underlying storage.
- a [layout regression test](<../crates/acedia-ui/src/host/selection_tests.rs#L822-L832>) found that a predictable temporary name could redirect a write through a link. [layout saves](<../crates/acedia-ui/src/host.rs#L444-L460>) now use a private, randomly named file in the same directory. the configured parent and layout input are still trusted.

## received findings archives

`acedia-evidence-verify` and `acedia evidence verify` check a received `md-zip` without extracting it. a repacked response with one changed byte passed zip crc and matched the pin for the altered file, but failed the manifest hash for finding 7, binding 11. changing only the markdown left both bindings consistent and failed the original pin. a report without traffic exited 0, or 3 with `--require-bindings`. see [operator instructions](<installation.md#verifying-a-received-findings-archive>).

- the [reader](<../crates/acedia-evidence-verify/src/archive.rs>) binds later reads to the blocks used to hash the original file. stored and deflated 64 mib local fixtures both passed at the exact expanded limit under a 32 mib virtual memory ceiling. lowering the limit by one byte refused both. debug, release and installed standalone results matched. this is a streaming check, not a memory guarantee for arbitrarily large manifests or directories.
- [binding tests](<../crates/acedia-evidence-verify/tests/export_verify.rs>) cover grouped directories, metadata identity, blank and binary bodies, both http renderings, duplicate keys, late stream corruption and resource limits. an unknown snapshot field skips only the identity recomputation and increments `identity_not_recomputed`. the [command tests](<../crates/acedia-evidence-verify/tests/export_command.rs>) cover the warning, single-dash flags, pins and all four exit codes. the [desktop command](<../crates/acedia-cli/tests/evidence.rs>) also handled a path named `--snap` without starting rune.
- the five synthetic [fixture archives](<../crates/acedia-evidence-verify/tests/fixtures>) were packed independently with libarchive and checked with unzip, not generated by the pinned go executable. the rust reader also refuses symlink inputs, inconsistent local records and gaps between members. traces of both debug, release and installed executables checking the pinned fixture showed no network calls, child processes, writable file opens or application-home access.

## operator review checks

- two independent runtimes tried to answer the same question at once. only one decision and its audit committed. the loser kept its previous view and received a revision conflict. all 32 additional runs of the race test passed. injecting a failed audit, an ignored snapshot write or a failed scope audit left the request pending in memory and on disk. [runtime tests](<../crates/acedia-runtime/src/tests/approvals.rs>) and [storage checks](<../crates/acedia-core/src/store/approvals.rs>)
- [reviewed decisions](<../crates/acedia-runtime/src/approvals.rs>) compare the request id, task and a digest of the stored fields. ordinary saves cannot remove an existing request, change its contents or replace its decision. cli and desktop scope decisions update one exact host and the matching audit in the same revision. the direct rust interface also supports recording a decision first, then applying it once after checking the current policy. neither path executes the original action.
- a [mock worker](<../crates/acedia-runtime/src/tests/activity.rs#L205-L249>) asked a question and stopped. the question stayed in the sealed workspace, not in its tool receipt. after two reopens, the answer was on the queued intent with no worker or deadline, and the mock still had one completion request. replaced, duplicated or missing [intent holds](<../crates/acedia-core/src/model.rs#L1403-L1432>) cannot be released or cancelled through review.
- the [rune panel](<../results/ui_snapshots/approvals.png>) lists pending requests or history for one task. [pointer tests](<../crates/acedia-ui/src/tests.rs>) check the request identity on the queued operation and the absence of controls for stale holds. [desktop tests](<../crates/acedia-ui/src/runtime_tests.rs>) reproduced a stale save undoing a pause and a click applying to a second identical request. saves now use the live document. [draft and intent edits](<../crates/acedia-runtime/src/edits.rs>) publish only after commit. a loopback fixture also caught refreshes probing stored listener addresses. desktop refresh now inspects only its own listeners and issues no credentials.
- the [cli fixture](<../crates/acedia-cli/tests/approvals.rs>) creates two tasks, filters pending requests and history, checks the exact id after opposite decisions on similar rows, and reopens the store to check the answer and audit. see [operator instructions](<installation.md#reviewing-operator-requests>) for withheld inputs and compatibility with older homes.

## activity and recovery checks

- a mock worker recorded one fact before an injected audit error. it stopped before the second call, charged 11 tokens for one turn, and left the task paused without recording a false success. reopening recovered one receipt with no second model request. the planner fixture likewise retained one new intent and did not dispatch it. asking the operator now ends the batch without turning the question into a fact. [runtime tests](<../crates/acedia-runtime/src/tests/activity.rs>)
- [publication](<../crates/acedia-core/src/store/activity.rs#L205-L255>) reserves a sequence for the task and worker. the sealed tool receipt, publication cursor and chained audit commit together. on a failed insert or audit, a separate write within the transaction can retain the sealed receipt and a task hold instead. the outbox contains no command to execute. four independent writers produced sequences 1–60 and 120 linked audit rows. three recovery readers published two deferred records once each. [storage tests](<../crates/acedia-core/src/store/activity/tests.rs>)
- [recovery](<../crates/acedia-core/src/store/activity.rs#L272-L324>) runs at startup for tasks in the saved workspace. an invalid key does not consume attempts. a damaged receipt or five failed recovery writes quarantine the record without blocking later ones. after successful recovery the task still needs review. [resume](<../crates/acedia-core/src/store.rs#L315-L387>) clears the exact hold observed at open only if no receipts remain queued, and only with a committed workspace and audit. check effects before resuming; never infer that a missing receipt means a tool did not run.
- invalid worker contexts produce only a refusal audit in the keyed runtime. trace reads cannot cross tasks. [memory](<../crates/acedia-agent/src/memory.rs#L60-L97>) previously evicted another task's trace for a shared worker name. retention and startup now use the newest 200 entries per task and worker. the restart test accepted a damaged older detail outside the window but refused damage to a retained record. this is not full history verification.
- [offline activity](<installation.md#reviewing-tool-activity>) and the [rune panel](<../results/ui_snapshots/logs.png>) show summaries without arguments or output. the publication cursor lets readers catch a recovered record even when a later worker sequence appeared first. the [cli fixture](<../crates/acedia-cli/tests/activity.rs>) needs neither keys nor a provider. the desktop fetches 20 summaries at a time for the visible task. logs show workspace events, not a live system stream.
- [runtime saves](<../crates/acedia-core/src/store.rs#L295-L400>) compare the loaded workspace revision and audit the new revision atomically. a stale runtime could neither overwrite a pause nor request a mock completion through `step` or `plan`. this check is not an execution lease.

## evidence and recovery checks

- a mock worker received the `report_finding` schema, submitted an ordered proof reference, and received separate finding and graph ids. after a restart the mock planner called `prove_goal` against the stored evidence and original capture. a second restart retained the met goal, two tool events and a valid audit chain. the fixture note, quote and cookie did not occur in the sqlite files inspected by the test. [restart test](<../crates/acedia-runtime/src/lib.rs#L974-L1104>)
- a worker needs an unexpired claim on its own intent. evidence writers recheck under the workspace lock. missing, foreign, unassigned, refused, streamed, truncated or damaged records fail the binding batch. the first role and note survive retries. each changed batch advances `evidence_version` once. `expected_version` compares against the loaded workspace. [binding tests](<../crates/acedia-agent/src/runtime/evidence_tests.rs>)
- declared poe is 0–4, default 0. only 3 or 4 can verify. every substantial quote must occur in a proof or verification response after whitespace normalization, with case preserved. at least one quote must have eight unicode characters. a quote cannot cross a response boundary. rewritten proof is blocked. unreadable or oversized bodies are not assessed. the decoder accepts identity and one gzip or deflate layer, with a 4 mib limit on both raw and decoded content. [assessment](<../crates/acedia-core/src/evidence.rs#L93-L296>)
- offline inspection still works after a capture is evicted. goal settlement additionally checks the graph relationship, both stored statuses and a matching current task recording for a linked asset. a domain suffix must start at a label boundary. this check makes no dns request. [settlement](<../crates/acedia-agent/src/runtime/bindings.rs#L283-L349>)
- the sealed index lets multiple ids share immutable snapshot bytes. a batch is limited to 64 records and 32 mib including headers and aliases. local tests covered concurrent writers, legacy index conversion, corrupt reuse, links, missing files and the 24-hour cleanup boundary. `acedia evidence check` and `acedia evidence collect` inspect local storage without opening sqlite. collection never removes indexed snapshots. [store tests](<../crates/acedia-core/src/evidence/storage/tests.rs>) and [cli test](<../crates/acedia-cli/tests/evidence.rs>)
- runtime saves authenticate the workspace id and revision. the marker and ciphertext commit in one sqlite transaction. wrong keys, missing halves, mismatched revisions, plaintext replacement of the marker and failed publication have regression tests. readable legacy json migrates on the next keyed save. old pages, backups, unrelated events and exported reports may still contain plaintext. [database tests](<../crates/acedia-core/src/store.rs#L708-L864>)
- the rune findings panel counts only the selected task. markdown, csv and json distinguish declared level from the stored assessment and evidence version. these views do not reverify the underlying bytes. the [findings scene](<../results/ui_snapshots/findings.png>) shows the empty state; [the rune test](<../crates/acedia-ui/src/tests.rs#L266-L314>) exercises a populated task and excludes another task's finding and retest.

## observed checks

- nine rust crates form one cargo workspace. `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --locked --workspace` pass offline.
- 528 tests passed with no failures or ignores: 110 core, 72 network, 8 local laboratory, 13 integrations, 24 standalone llm, 94 agent, 79 runtime, 89 ui, 20 cli integration and 19 verifier tests. all 524 from the previous checkpoint still passed, with four additions. one test runs the installed nuclei engine and is skipped where none is installed.
- the first debug and release findings images differed: the coverage graph used random ids for the layout, and two labels overlapped. the new tests also reproduced a crash for a task with no company assets. both regressions now pass. [coverage layout and tests](<../crates/acedia-ui/src/graph.rs#L121-L373>) use stable asset ordering, ignore foreign edges and allow rows to extend down the scrollable panel when labels would overlap. the asset and coverage labels omit url credentials, queries and fragments. this does not sanitize arbitrary free text or other views.

## prior runtime and installed checks

the earlier checkpoints cover stream recording (`acb6404`), har transfer (`13e06a4`), rewrite rules (`14c5860`), udp associate (`a584a49`), socks5 recording (`0729b90`), the recording proxy (`b9931b7`) and the tool runtime (`552a8bc`). the installed protocol examples below are historical observations, not additional live tests in this increment.

- the model transport echoes tool calls and tool results through chat completions, anthropic messages, responses and ollama bodies; each shape is checked offline.
- agents run real tool loops. a worker executes tool calls through `ToolRuntime`, each result returns to the model, and the run ends at a final answer, an operator hold, the intent budget or the wall clock. a stale claim never writes its result back. the planner runs a round only when no ready or running work exists.
- tool admission checks the running task, authorization and role. worker calls require a live claim. the local fixtures cover successful and refused calls, durable `tool_events` and hash-chained audit rows. the earlier runtime ignored the two write errors; the keyed runtime now handles them as described above.
- a fact is authoritative only when its evidence line quotes the recorded tool output of its intent or an operator statement. a negative conclusion needs an observation scope. the earlier verbatim finding check has been replaced by the role-aware assessment above.
- the hypothesis tree is synchronized with sub-objective decomposition. goals split into and/or sub-objectives, evidence updates beliefs in log-odds with verbal updates damped, flat verbal edits stall a branch, a blocked leaf splits into a minimal probe, a core validation and a false-positive check, and a fixed-precedence routing tells the planner to act, verify, ask a human or abstain.
- scoped http is recorded as sealed traffic with masked sensitive headers; the model never receives the clear value. a mutating request needs a completed read-only baseline and holds one mutation lease per task and host.
- the recording proxy intercepts http and https per task. every connection carries a task token that is compared in constant time, only a started authorized task holds a proxy scope, each upstream address is checked against that scope and the never-list, and the first resolution of a host is pinned. an intercepted credential is masked in the ordinary view and sealed for replay.
- a refused connection is recorded without any upstream request: no token gives 407, a token of a task without scope or an undeclared target gives 403, and the denial reason names which. this was observed in the local laboratory with a loopback https origin whose certificate the recording ca issued.
- the socks5 listener serves connect only. a client authenticates with the task id as username and the task token as password, the target gate and a pacing slot precede a pinned dial, and at most 64 streams relay with half-close. each direction keeps an exact byte count and a sealed capture of up to 4 MiB; the record holds an 8 KiB preview and the rest spills to a sealed blob. a client offering no authentication, a wrong token, an unsupported command and an undeclared target are each refused and recorded.
- udp associate is opt-in. a client source is pinned to its first datagram, every destination passes the target gate and a scoped resolution to one ipv4 address, at most 1000 datagrams and 4 MiB are forwarded per association, and the association closes with its tcp control connection or after an idle interval. each forwarded datagram is recorded sealed in both directions. an undeclared target, a fragment and an ipv6 destination are recorded and dropped, and a datagram from another source port is ignored.
- `acedia capture run --udp` opts in; the choice persists and applies to the live listener.
- two processes opening one fresh home share one recording certificate authority and one secret key: creation is exclusive and a process that loses the race waits for the winner's pair. this was found by the installed binaries, where `capture run` and `capture status` opened a new home at the same moment.
- a liveness probe closes a connection before sending anything. it is neither logged as an error nor recorded as a refusal on either listener.
- the recording proxy runs declarative rewrite rules. a rule is enabled or disabled, lives in the request or the response phase, and runs in priority order so the highest priority applies last. a rule is atomic and fails open: when one of its actions fails none applies and the message goes on unchanged. a rule cannot change the scheme, host, port, framing, Host or Proxy-* headers, and body rules skip binary, large, encoded and streamed bodies. a sensitive action keeps its value out of the trace behind a process-scoped fingerprint. the exchange keeps the messages the client sent and the target answered; every change is in its trace labels.
- the identity diff compares two recorded exchanges without sending anything. it reports both statuses, whether method, url, non-credential headers and request body match, whether the credentials were the same, different or not observed, whether the decoded responses are equal and which top-level json fields changed. it reads the original headers from their sealed record and never returns a credential or body value. gzip and deflate responses are decoded for the comparison and json key order does not count. the body comparison is omitted with a named limitation when the evidence is incomplete, rewritten, streamed, oversized, undecodable, answers 401 or uses an encoding the diff cannot decode. the result describes captured evidence; it is not an authorization verdict and different credentials do not prove different users.
- the `diff_identity` tool runs the comparison for a worker of the task that owns both records; `acedia traffic diff` runs it for the operator. on the installed binaries the diff of two imported records with the same request and a changed session cookie reported a matching request, different credentials, unequal bodies and the changed field `role`, returned no credential value, and refused the same record twice.
- the recording proxy records websocket and server-sent event streams. a websocket handshake is answered on the raw connection, for plain requests and for intercepted https requests; the head reaches the target with its upgrade headers, the answer returns to the client and both directions are then relayed byte for byte while every text and binary message is sealed in arrival order. a server-sent event response streams to the client as it arrives and each event is recorded with its name, id and retry. one payload is cut at 1 MiB, a stream keeps at most 10000 messages and 32 MiB, and a marker names what was dropped. a stream is one exchange: status 101 and a `ws` url for a websocket, the real status for an event stream.
- on the installed binaries a websocket handshake through `acedia capture run` answered 101, a client message and the target's answer were both recorded under the task, a direction filter kept only the server's message, and an event stream reached the client with both events recorded; a handshake without credentials was refused with 407 and recorded as such.
- the `traffic_messages` tool pages the messages of a stream record for a worker of its task with a direction filter, at most 50 per page and a preview of at most one kibibyte; `acedia traffic messages` lists them for the operator.
- the traffic book imports and exports har 1.2. an import accepts at most 2000 entries and 32 MiB of decoded bodies, keeps the valid entries when others fail, strips url userinfo and never applies the rewrite rules. a repeated import is idempotent: an exported entry keeps its exchange id and an external entry receives an id derived from its time, method, url, status and body digests. an export emits at most 1000 entries, 20 MiB of raw headers and bodies and 31 MiB of json, and reports which cap stopped it. exported header values are the masked ones; the sealed originals never leave the book.
- `acedia traffic import-har` and `acedia traffic export-har` run the transfer through the sealed book and append a hash-chained audit row. on the installed binaries an import of three entries kept two, reported the third, stripped the url userinfo and skipped both entries on a second run; the export named both exchanges and carried neither the bearer token nor the url credentials.
- `acedia rewrite import` refuses an enabled rule that fails validation before anything is stored; `acedia rewrite list`, `remove` and `clear` manage the stored rules, which apply to the proxy at once and survive a restart.
- `start capture` in the desktop and `acedia capture run` start the proxy and the opt-in socks5 listener on loopback listeners of one thread. `acedia task socks-url` prints the socks5 url of a task, `acedia traffic streams` lists recorded streams and refusals, and a command through the local development backend receives the url as its `all_proxy`. the token of a task is sealed in the database, the panel shows the proxy url with the token masked, and `acedia task proxy-url` prints the real url for tools. the local development backend sets proxy environment variables. this is not network isolation. the shared application runtime leaves agent process execution disabled until the operator selects the local development backend.
- the installed binaries ran this flow across processes against a loopback origin: `capture run` in one process, `task proxy-url` in a second, then a proxied request answered 200, an anonymous request 407 and an undeclared target 403, all three listed by `acedia traffic list` with their reasons. the socks5 flow ran the same way: `capture run --socks5` in one process, `task socks-url` in a second, a relayed request answered 200 with its stream listed by `acedia traffic streams`, and an anonymous greeting and an undeclared target were each refused and recorded.
- `bash` runs one simple command through an explicitly selected isolated backend. compound or dynamic shell syntax is refused, code-denied programs never pass on a persistent allow rule, network commands need the unconfigured egress proxy, and an unlisted command waits for an operator decision.
- the earlier workspace tests rejected parent references and linked files below the task root. they did not establish that the root itself cannot be redirected. scanner output ingests as third-party intelligence, never as a finding.
- the desktop, the cli and direct rust consumers share `acedia-runtime`. start, pause, resume, approval decisions and scope approvals run the same handlers, and the desktop panels follow the runtime document. the installed binary was exercised offline through `task new`, `start`, `step`, `pause`, `resume` and `allow`: a step without a provider reports that no profile is configured and opens no socket.
- scope and network requests open a pending approval and grant nothing. a denied request never widens scope; an allowed one is applied by the operator.
- a fresh data directory seeds no provider profile and makes no request. without a configured provider the engine idles and the state is kept.
- all panels start locked in a responsive fullscreen tiled workspace. `float panels` enables floating, dragging and resizing. offline rune images cover dark, light, findings, models, assets, approvals, logs and minimized scenes. the exploration panel shows the open hypotheses, the strongest belief and the next planning turn.

## what is not established

of the 142 rows, 6 are marked implemented: received archive verification (u055), the denylist for persistent allow rules (u076), the risk of a pending request (u083), the chain of models with its breakers (u099), the local test laboratory (u123) and the proof of a cors claim (u126). 99 are in progress and 37 are planned. every row that is not implemented records what is missing. the [machine-readable inventory](<feature-inventory.json>) now has 596 references in its rows and 33 more for seven [additions beyond upstream](<feature-inventory.md#additions-beyond-upstream>). all 629 matched passing test names by suffix, including repeated references and tests of explicit refusal. no row changed status: the inventory keeps 6 implemented rows, 99 in progress and 37 planned. see the [unfinished list](<feature-inventory.md#unfinished-behavior>).

- the desktop checks ordinary lifecycle changes, not arbitrary in-process mutation or reuse of identical ids and metadata. it has no global admission queue, delayed intent scheduling or full record navigation. the conversation with the main agent is stored and answered, with no streaming reply. the session engine steps one task at a time in one thread. a task that reaches its budget reserve runs one closing round and then settles, and a task whose goals are all met settles once no work is running or waiting. either way it records one outcome event. a settled task can be reopened once it has an open goal and budget left. an idle or failing task is reported and left alone, not resolved. a started task makes model calls until it is paused, settles or is stopped. revision conflicts surface on operations and refresh, not continuously. the traffic panel is neither an authenticated index nor a body-access audit.
- report publication does not commit the file and database in one transaction. it holds a sqlite writer reservation while checking and writing the file, which can delay other writers. it assumes a trusted local account and does not guard against every possible directory race, power failure or malicious markdown. exporting a file adds no audit entry. saving a report update does. the cli opens the normal runtime, which can run migration and receipt recovery.

- a verified archive establishes consistency of the included bindings where checked. only an independently trusted pin ties the file to the sender's bytes. neither establishes capture authenticity, completeness, freshness, finding truth or the state of any target. there is no end-to-end test from the pinned application writer or a local findings bundle writer yet.

- u050 covers tool receipts only. complete sessions, main-agent segments, token events, streaming text, sse catch-up and slow-subscriber handling are missing. the plaintext summaries and holds are not authenticated by the offline reader. legacy detail remains plaintext. no quarantine repair tool exists. startup bounds detail per worker, not total worker count.
- local review is not the full approval system (u079, u085–u086, u094, u136). the application leaves requests pending. only the [isolated wait](<../crates/acedia-agent/src/runtime/tests.rs#L27-L86>) distinguishes a system timeout from an operator denial. there is no durable expiry, authenticated remote identity, complete rule or model attribution, execution link, batch decision or approval export. the cli resolves the id again at decision time; it does not carry a digest across invocations. the display filter is not a general secret detector. operator answers may enter subsequent model context.
- the workspace, tool effects, receipt and evidence files do not form one crash-safe transaction. the configured `update_finding_report` commits a workspace revision before its receipt. that can also save other in-memory changes, including an active claim. an isolated tool without that target only changes memory. do not assume other direct tool calls save the workspace. if both queue and workspace writes fail, even the pause can be lost. a recovered receipt can describe effects missing from the last saved workspace. recovery cannot guarantee exactly-once execution. independently running engines can act before a revision conflict is detected. a local scope refresh can withdraw stale permissions here, not instantly revoke them in another process. not all proxy operations commit with their audits.
- an older authenticated evidence index can be replayed. collection does not check workspace or archive references. neither malicious directory swaps nor power loss were simulated.
- before a report is written, the original status model still couples assessment to draft, suspected and verified findings. full triage and separate report workflow states, dismissed exclusions, reporter switches, inherited evidence, class-specific header proof, independent retests and writing findings bundles remain incomplete. an evidence version does not order two successive report edits against unchanged evidence. a queued export checks the entire finding instead. reading retest history does not run a retest. the local evidence format does not imply upstream wire compatibility.
- other gaps include the json api, auth and sse; sandbox isolation and per-task networking; transparent protocols and hooks; goals, main-agent, retester and auto roles; endgame settlement, digests, tool retrieval and prompt catalog; knowledge lookup, dnslog, ghidra, mcp, skills and custom tools, web search, interactive shell, notifications, chat bridge, remote archives and a desktop background engine. bubblewrap network calls remain refused. the pre-existing network hook draft did not compile. both draft sources and the original wiring [patch](<../crates/acedia-net/src/hooks/wiring.patch>) are preserved outside the build. no hook behavior is claimed.

## next implementation priorities

- score profiles by recorded reliability instead of the order set by hand.
- the scan with the real engine covered a loopback target only. the engine never uses a proxy for a loopback address, so that scan left no recorded traffic. a scan of another host through the recording proxy has not been observed. do not contact any target that is not a local fixture.
- compare the original triage and separate report workflow states, including dismissed counts and proof exclusions, with the pinned database. keep operator dispositions independent of automatic reassessment. show a plaintext warning next to the full export action as well as in reports.
- reconcile receipts and evidence that were published without a corresponding workspace save. keep quarantined records available for review without repeating actions.
- compare a local archive from the pinned writer if one becomes available. keep absent optional integrations explicit and test only local fixtures or mocks.

## verified installation and release checks

[verification](<../scripts/verify-inner.sh>) compared the same twelve rune scenes. none changed: this round added a way to move recorded traffic, and nothing that is drawn. after [installation](<../scripts/install.sh>), all twelve installed snapshots matched both builds byte for byte. the [release and installed hashes](<../results/installation-hashes.txt>) matched for each of the three executables. the desktop now has sha-256 `6b31dc2e721621dc81095ef7d81d505ab1a4b98e32794e1ad47b5d4952a5ea55`. the llm and verifier hashes did not change. the installer repeated the same 528 tests before copying binaries. the installed launcher's default snapshot matched the verified dark scene.

## previous installation: the pace of requests

the earlier verification compared the same twelve rune scenes. the approvals scene had changed with the `noise` row. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `76da034d5989992b8f5ad6790fe9c811a7a7450dbd5fae2aadb4b10fe044a92f`. the installer repeated 524 tests before copying binaries.

## previous installation: the rules of a scope

the earlier verification compared the same twelve rune scenes. the task form scene had changed with its hint and the order of its buttons. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `bb5c1429f41c9594a91fe27a9623d6f8faae6570a5f8d364b7c7eca3fe8b2a6e`. the installer repeated 516 tests before copying binaries.

## previous installation: the targets a tool call declares

the earlier verification compared the same twelve rune scenes. none had changed. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `e8ef101363a15aefa06447737295cbfd8beb948b022f2ee7dc62a7009b9e18dc`. the installer repeated 510 tests before copying binaries.

## previous installation: decisions on tool calls and the narrower guard of the planner

the earlier verification compared the same twelve rune scenes. the approvals scene had changed with the `decisions` view. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `77c61bcca73a0234dd2eea84d637cd04bb391372280331eb307ff92888c10abb`. the installer repeated 504 tests before copying binaries.

## previous installation: a judge for a command that no rule decides

the earlier verification compared the same twelve rune scenes. the models scene had changed with the control that names a judge. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `ee4a437a6ba69096099b3a8faf62e0577b80d5d6bb54979a902661ef5fa971a6`. the installer repeated 499 tests before copying binaries.

## previous installation: turbo mode for a task

the earlier verification compared the same twelve rune scenes. the scenes that show the tasks panel had changed with the control for turbo mode. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `bf305660a6fd99cdf18366bde837553bfbd1e8590b0f4dffced52cab7fe679dd`. the installer repeated 490 tests before copying binaries.

## previous installation: the target gate and the posture of the unfinished tasks

the earlier verification compared the same twelve rune scenes. the scenes that show the tasks panel had changed with the control for the gate. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `42274ce1f405160e9b23f56794ed48ec0a2a7cc039c6b3fa203c2c77879ae795`. the installer repeated 484 tests before copying binaries.

## previous installation: the coverage ledger of a task

the earlier verification compared the same twelve rune scenes. the assets, models and profile scenes had changed. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `cb6ab102f66a4e976bfc78b9b345ff1d66f2db595d15cb25ddb341a3a8eaa2e3`. the installer repeated 479 tests before copying binaries.

## previous installation: what each call to a model sent

the earlier verification compared the same twelve rune scenes. the models scene had changed because a profile shows the size of a call to it. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `acffc07ddd2d5bbfe392148ef38562435a9135a9b179b11a1e1237085801a1d1`. the installer repeated 472 tests before copying binaries.

## previous installation: searching assets with an expression

the earlier verification compared the same twelve rune scenes. the assets scene had changed because the panel has a search field. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `6c712ffc6f26b9c838d50fb71a0b8aa035a216af7ed9892c148047a6537255b8`. the installer repeated 464 tests before copying binaries.

## previous installation: the lessons of a closing round

the earlier verification compared the same twelve rune scenes. the models and profile scenes had changed because both show the tools panel, which lists the closing tool. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `eceb356dac42f845f97f5b1a8e4da6f15dd03dfe36219481b2db7a2faa8b962e`. the installer repeated 454 tests before copying binaries.

## previous installation: a scan with the real nuclei engine

the earlier verification compared the same twelve rune scenes, none of which changed. the suite included the scan with the installed engine. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `178b7ab9cb50880bd1843fa879ed3db7552801e9761eec31e6be0353cf85aa7d`. the installer repeated 447 tests before copying binaries.

## previous installation: what a worker is given

the earlier verification compared the same twelve rune scenes, none of which changed. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `1fa7a3f89953131c3d955e69623aec9bde8eba697eaef4d9acc506b52baf2b54`. the installer repeated 445 tests before copying binaries.

## previous installation: replaying a recorded exchange

the earlier verification compared the same twelve rune scenes. the traffic scene had changed because the panel has a replay button. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `ff727fed6580823f6ddc8d3c955ebb35bc344547de8e0aa727d9c6bf798e7376`. the installer repeated 443 tests before copying binaries.

## previous installation: the proof of a cors claim

the earlier verification compared the same twelve rune scenes, none of which changed. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `91f9a179ed9ef16ada76b830804828bbbfc66fdd486a559e6b0abc5d6185e188`. the installer repeated 435 tests before copying binaries.

## previous installation: the chain of models, its priorities and its breakers

the earlier verification compared the same twelve rune scenes. the models scene had changed because a profile shows its priority and its context window. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `fb20b7aae6681bd0f321024af4d078942b5f4bafa44b263938753040f85e7709`. the installer repeated 428 tests before copying binaries.

## previous installation: allowing a command once or for good

the earlier verification compared the same twelve rune scenes. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `69b0f8c3b3e297d4892ecb1f13ce1b04e50d032150395a695744ebd4f0c8b47a`. the installer repeated 416 tests before copying binaries.

## previous installation: the risk of a pending request

the earlier verification compared the same twelve rune scenes. the approvals scene had changed because requests show their level and reasons. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `e6891fef825658e5913060002fd15034e581671c31efe0cedcc06ee112268bcc`. the installer repeated 410 tests before copying binaries.

## previous installation: a waiting direction without a request

the earlier verification compared the same twelve rune scenes. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `819245d9dd61daf2a29d8b0096900fdf6c86e3a88eb9761ece33e351d2c3ca42`. the installer repeated 401 tests before copying binaries.

## previous installation: a real conversation with the main agent

the earlier verification compared the same twelve rune scenes. after installation, all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `f4d09296cdf99c0674bc15d79d3af738297b5ad89883091fd7a9d7ff3a3410e3`. the installer repeated 398 tests before copying binaries.

## previous installation: the hypothesis routing checked against the reference

the earlier verification compared the same twelve rune scenes, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `5abfb6292cc155451e817442e10e5ec50ee0d08e96f687a77f57b331f684011a`. the installer repeated 392 tests before copying binaries.

## previous installation: pause, resume and cancel a direction

the earlier verification compared the same twelve rune scenes, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `c41fcba9bf1992eeaa121af42e79c7fb958099755e94714258a98f2fd64f0d49`. the installer repeated 390 tests before copying binaries.

## previous installation: a stored outcome, chain order and recorded health

the earlier verification compared the same twelve rune scenes, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `805e31cecc7e26ec9f1634f2b9384011bdd712379f80768bf33996c516af8290`. the installer repeated 387 tests before copying binaries.

## previous installation: new goals, reopening a settled task and a recorded outcome

the earlier verification compared the same twelve rune scenes, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `ba313479fac04b656a7aa8d7d3a76395c94e3bdb9433b0ab00e6d9caec7da2c3`. the installer repeated 385 tests before copying binaries.

## previous installation: settlement on met goals, profile editing and task model chains

the earlier verification compared the same twelve rune scenes, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `eb22bd5c6b9ddfc83815ca82ebaac20c31f20b51907ebddf3eae8cdde76496eb`. the installer repeated 383 tests before copying binaries.

## previous installation: scope rules, budget control and the closing round

the earlier verification compared the same twelve rune scenes, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `36665fb7cfffacde087c151f18f714ecd9baf3ba71c223a44d587a43d68127b0`. the installer repeated 379 tests before copying binaries.

## previous installation: desktop task and intent forms

the earlier verification compared twelve rune scenes including the new task and intent forms, and all twelve installed snapshots matched both builds byte for byte. the desktop had sha-256 `06806f0e86c4fb61260a66496e74f7cf83cc344b912c03c404cec65736b33182`. the installer ran all 374 tests before copying binaries. the installed launcher's default snapshot matched the verified dark scene.

## previous installation: desktop profiles and report citations

the earlier verification compared ten rune scenes including the new profile form, and all ten installed snapshots matched both builds byte for byte. the desktop had sha-256 `3062202a0a2e5b6071f7ba209cd76fffe2e785413fc74ddaf3b1a17bfbd5b9b8`. the installer ran all 352 tests before copying binaries. a synthetic three-record citation batch returned counts of two and one for the two distinct ids, with one uncited record. debug, release and installed output matched, all three network syscall traces were empty and the fixture home was not created.

## previous installation: stored finding reports

the previous [verification](<../scripts/verify-inner.sh>) compared nine rune scenes: dark, light, findings, reports, models, assets, approvals, logs and minimized. all nine matched byte for byte in debug, release and the installed launcher. reports is new. approvals changed to explain the task excerpt limit and where to export full text. the other seven matched the task selection increment. optimized snapshots require rune's `tooling` feature. captures use `--at 1` for settled dimensions.

[installation](<../scripts/install.sh>) repeated the same 344 tests and copied the verified executables without an intervening rebuild. byte comparison and [sha-256](<../results/installation-hashes.txt>) matched for all three binaries. the desktop hash changed from `b33fb7fbe11cb7ed1e2e1c1e7fbe45ea0957bd3ee0fef15f5019e07105c9b48c` to `8dd83771d660b482ce946c3ad695087d0c8079ab9599841dfc7136cd73029587`. the verifier hash is `3d3143df7e88b3b9543b80a2ecc53fec46c5fb353ddfe07c9fbe7f29f9a0fff9`. the independent llm pool's dependency tree and its hash `66e3c7bb589a812bce73f0f42c59994317f86568211b534a106c1b96cfca0226` were unchanged.

both release and installed commands passed twelve tests from the [report](<../crates/acedia-cli/tests/report.rs>), [approval](<../crates/acedia-cli/tests/approvals.rs>), [activity](<../crates/acedia-cli/tests/activity.rs>), [evidence](<../crates/acedia-cli/tests/evidence.rs>) and [standalone verifier](<../crates/acedia-evidence-verify/tests/export_command.rs>) fixtures. a paused fixture produced the same task markdown (8,796 bytes), full markdown (10,305 bytes) and path-only stdout in debug, release and installed builds. all six exports wrote mode 0600 in a 0700 directory and had empty network syscall traces. [archive checks](<../scripts/check-export.sh>) compared json and exit codes from both entry points. the installer also listed tasks and checked an empty evidence store in a fresh home. the llm cli listed a temporary configuration. no live workspace or provider was used.

## the public release

the author named the destination: a public repository `mitige/acedia` on github. it was created and published on 12 december 2026 from a clean export of this checkout.

- **what was published.** 152 files: the nine crates, the scripts, the documents, twelve interface screenshots, the desktop entry, the icon, the license and a readme written for the public. the sources are those of commit `cdc6e52`.
- **what was left out on purpose.** the skill playbooks and wordlists under `assets/`. they were copied from the reference project, include offensive material, and their licenses have not been reviewed. the application does not depend on them: the skill library returns an empty book for a missing directory and nothing in the runtime calls it. also left out: the list of installed hashes, which names local paths, four duplicate or stale screenshots, the local git history, the build directory and the generated traces.
- **the review before publishing.** the export was scanned for home paths, store paths, an email address, token formats and private keys. one document named a local checkout. it now names the upstream repository instead, here and in the published copy. the only other file with a local path was not exported.
- **the history.** the published repository has its own history of one commit, authored as the account that owns it. this checkout and its history were not rewritten.
- **the readme.** it states what differs from the reference application, when each is the better fit, what is missing, how to install and how to use the desktop. the author's own reason for starting acedia has not been supplied, so the readme does not state one. it names the requirements the author set instead.
- **the install command.** a fresh anonymous clone of the published repository was made and `./scripts/install.sh` was run from it on this machine. it passed 401 tests, compared the twelve scenes and checked its installed copies. a download of the dependencies from empty caches and a build on another machine were not exercised. that run replaced the installed binaries with the clone's build, which has the same sources and another hash because a build records its path. the binaries recorded above were installed again from this checkout afterwards.

still open for a later release: notices for third-party dependencies have not been assembled, the licenses of the reference project's own bundled data have not been reviewed, and no release tag, package or binary download exists. the installer is the only way to get the desktop.
