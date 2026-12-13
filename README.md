# acedia

acedia is a local desktop and command-line workspace for authorized security work where every verified finding must quote a recorded target response. a planner opens exploration directions, workers execute them through scoped tools, and every task, exchange and finding stays in one local sqlite database with aes-256-gcm sealed evidence. nothing contacts a target unless a task explicitly authorizes and scopes it.

the review loop comes first. if you write up a finding and a later capture binds new responses to the same host, your quotes may still match while the report no longer describes the latest evidence. acedia marks that report `stale` without altering your triage decision. [the findings panel](<results/ui_snapshots/reports.png>) shows triage status, stored markdown and machine quote verification side by side, with no model account or network call required.

![the tasks, exploration and chat panels in the dark theme, showing sample data](<results/ui_snapshots/dark.png>)

## why acedia exists

[artex](<https://github.com/BaaRai/ARTEX/tree/e847595863762a17a5772f5601dc235c467f15b2>) links tasks, exploration graphs, recorded traffic and evidence-backed findings, but running it requires a go server, postgresql and an embedded next.js web interface. acedia keeps that evidence-linked workflow on a single linux workstation in nine rust crates, a native [rune](<https://github.com/anomalyco/rune>) window, and local sqlite plus aes-256-gcm sealed blob files.

three other design boundaries shaped it. [acedia-llm](<crates/acedia-llm/src/lib.rs>) had to stand on its own as a rust library and cli with its own profile format, circuit breakers, context-size accounting and `env:` credential references, decoupled from any external harness or shared secret store. received findings archives had to be verifiable offline via [acedia-evidence-verify](<crates/acedia-evidence-verify/src/lib.rs>) without opening a database or loading a master key. and exploration planning needed a full bayesian hypothesis tree with barrier audits, counterexamples, portfolio ranking and human-fork tickets ported from [solve-anything](<https://github.com/mitige/solve-anything>), paired with an offline-discovered local `nuclei` pipeline.

## how it differs from artex

| | artex at `e847595` | acedia at this release |
| --- | --- | --- |
| stack | go server, embedded next.js ui and postgresql | nine rust crates, native [rune](<https://github.com/anomalyco/rune>) desktop and sqlite |
| access | multi-user web panel, authenticated json api and live sse stream | single-machine desktop and cli; no web ui, http api or live event stream |
| isolation | server-side container sandbox runner | none; agent command execution stays disabled until you opt into the unsandboxed local development backend |
| model access | server-owned provider config | standalone [acedia-llm](<crates/acedia-llm/src/lib.rs>) pool usable as a library or cli on its own |
| evidence | server-managed storage | aes-256-gcm sealed snapshots, portable traffic archives and a [standalone archive verifier](<crates/acedia-evidence-verify/src/lib.rs>) |
| beyond artex | | two-phase tech-aware `nuclei` pipeline with offline local discovery, `solve-anything` hypothesis portfolio and barrier engine, target-aware desktop intents and stored task outcomes with lessons |

choose acedia when you run engagements from one linux workstation and would rather not maintain postgresql or a web server, when you want to verify a received findings archive offline before trusting it, or when you want a self-contained rust llm pool with circuit breakers and context telemetry. choose artex when several operators share one deployment, when you need container sandboxing, or when you rely on its authenticated api, web dashboard, notifications or ghidra/mcp integrations.

**acedia is not a finished replacement.** its [feature inventory](<docs/feature-inventory.md>) maps all 142 source-backed areas of artex at `e847595863762a17a5772f5601dc235c467f15b2`. at this release, 23 rows are `implemented`, 84 are `in_progress` and 35 are `planned`, with every gap tracked under [unfinished behavior](<docs/feature-inventory.md#unfinished-behavior>).

## quick install

requirements: x86_64 linux, a graphical session, [nix](<https://nixos.org/download/>) with flakes enabled, and python 3 for the inventory gate.

```sh
git clone https://github.com/mitige/acedia.git && cd acedia && ./scripts/install.sh
```

[scripts/install.sh](<scripts/install.sh>) formats, lints with warnings denied, runs the full workspace test suite and inventory check, builds debug and release binaries, compares twelve desktop scenes byte for byte between debug and release, installs `acedia`, `acedia-llm` and `acedia-evidence-verify` under `~/.local`, and checks their sha-256 hashes. add `~/.local/bin` to `PATH` and run `acedia`.

the installer runs offline against locked flake and cargo inputs. on a fresh machine whose nix and cargo caches are empty, fetch the locked inputs once before running the installer:

```sh
nix develop --command cargo fetch --locked --target x86_64-unknown-linux-gnu
./scripts/install.sh
```

only the cached offline path has been exercised here; a clean download from empty caches was not tested.

**upgrading an existing home.** stop acedia and [back up the data directory and original master key together](<docs/installation.md#before-opening-an-existing-home>) before opening an existing home. opening a database migrates it to schema 3 automatically, and storing a finding report writes `sealed:workspace:v2`, which earlier builds refuse to open.

## using it

- **start a scoped task and queue targeted directions.** choose **new task** to set a title, company, authorized hosts or rules and an optional goal (default budget: 2,000,000 tokens and 4,000 turns). open **add intent** (or run `acedia task intent <task-id> --target <host>`) to pick an in-scope target chip or enter a host; out-of-scope targets are refused before creation, and accepted targets anchor into the company asset graph. [details](<docs/installation.md#creating-a-task-with-its-targets>)
- **run the autonomous engine.** toggle **start** in `tasks` to step running tasks in the background. the planner reads a nonce-framed data envelope (`U027`), tracks hypotheses with bayesian updates, barrier audits, counterexamples and mc-nest/puct recommendations (`U043`), and avoids closed-hypothesis variants or hosts holding an active mutation lease (`U042`, `U084`). workers run under deterministic fail-loop, sleep-poll-loop and constant-response gate breakers (`U030`) that hold the intent for operator guidance instead of spinning.
- **connect local `nuclei` without downloads.** click **detect installed** in `settings` or run `acedia settings nuclei --detect` to locate an existing local `nuclei` binary and template directory offline. `nuclei_scan` caps `-rl` and `-c` to the active noise governor (`off`, `quiet`, `balanced`, `aggressive`), routes through the paced recording proxy, shares a 24-hour memo across canonicalized targets and sorted filters, runs `mode: "tech"` fingerprinting followed by `mode: "targeted"` / `auto_tags: true` tag derivation from observed facts, assets and response headers, and inserts newly discovered in-scope endpoints into the asset graph.
- **review approvals, answer questions and steer via chat.** pending command, scope and operator-question requests land in `approvals`, with `allow once` on bash commands and an inline reply editor on pending questions. the chat panel talks to the task's main agent, which reads recorded state and can add, pause or cancel directions without widening scope, changing goals, contacting targets or reporting findings. [details](<docs/installation.md#writing-to-the-main-agent>)
- **deduplicate, export and move evidence.** `report_finding` suppresses 3-axis sha-256 duplicates across active findings in the task and shared-asset tasks of the same company, with an optional fail-open `/v1/systemone` triage client (`U037`). `acedia task report <task-id>` exports markdown; `acedia-evidence-verify --require-bindings <archive>` validates a received archive offline; `acedia traffic export-archive` and `import-archive` move raw headers, blobs and rewrite labels between homes with different master keys (`U062`). exported archives are plaintext on disk, so review them before sharing.

three invariants hold on every path: a task requires explicit authorization and scope before any tool runs (model output can grant neither), deny rules override allow rules, and a finding becomes `verified` only when its quotes match recorded proof or verification traffic.

## known limits

- **no sandbox.** enabling agent commands selects `LocalDevelopmentOnly`, which runs commands directly on your machine as your user. container isolation (`U087`–`U092`, `U096`) is not built.
- **partial role set.** only the planner, worker and main-agent roles run; artex's dedicated goals, retester, auto and pentest roles are not implemented (`U013`, `U056`).
- **local-only scanner tests.** the `nuclei` pipeline has been tested with stand-in binaries and with an installed `nuclei` v3.11.1 binary against a local loopback server only; no external target was scanned.
- **unwired coverage-mode ui/cli.** the Active-SLAM coverage frontier, profiles (`web_api`, `auth_access`, `recon_surface`), completion blocker and operator waivers work in `acedia-agent` (`U035`), while desktop task-form and cli flags to create coverage-mode tasks or waive cells are not wired yet.
- **no multi-user or external integrations.** there is no web ui, authenticated http api, streaming chat, transparent proxy, tamper hook vm, mcp client, ghidra bridge, dnslog or notification channel (`U003`–`U007`, `U065`, `U073`, `U095`, `U106`–`U122`).

## interface

panels open locked in a monochrome fullscreen grid with [dark](<results/ui_snapshots/dark.png>) and [light](<results/ui_snapshots/light.png>) oklab themes. select `float panels` to drag or resize them. number keys switch the six workspaces, `tab` moves focus, `super+alt+arrow` carries the focused panel across workspaces, `t` switches theme, `l` toggles locking, and `escape` restores the gesture origin. all checked-in screenshots come from offline fixture scenes rather than live user sessions.

## developing

```sh
nix --offline develop --command cargo test --locked --offline --workspace
./scripts/verify.sh
```

all tests use local fixtures and loopback mocks and make no external requests. start with [crates/acedia-runtime/src/lib.rs](<crates/acedia-runtime/src/lib.rs>), which backs both [crates/acedia-cli/src/main.rs](<crates/acedia-cli/src/main.rs>) and [crates/acedia-ui/src/host.rs](<crates/acedia-ui/src/host.rs>). [acedia-core](<crates/acedia-core/src/model.rs>) holds the domain model, hypothesis engine, scope rules and sqlite store; [acedia-agent](<crates/acedia-agent/src/engine.rs>) runs model loops, data envelopes, loop guards and tools; [acedia-net](<crates/acedia-net/src/lib.rs>) handles scoped http, pacing, mitm/socks5 capture and portable archives. [docs/checkpoint.md](<docs/checkpoint.md>) logs what each increment tested and left open.

`acedia-llm` keeps its own configuration separate from `acedia llm` and resolves secrets by `env:NAME` reference (or `vault:NAME` when embedded with a vault). inside `acedia`, model profiles accept input context (`--input-tokens` / `--context-window`), output token limits (`--output-tokens` / `--max-output-tokens`), reasoning effort (`--effort low|medium|high|extra-high|max`), and either an `env:NAME` reference or a normal api key pasted into the masked desktop form or `--api-key-stdin`, which is sealed locally in aes-256-gcm under `vault:profile.<id>` rather than stored in plaintext. the repository ships no skill playbooks or wordlists.

## license

agpl-3.0-only, in [LICENSE](<LICENSE>), matching the upstream reference project. third-party dependency notices have not been compiled yet.
