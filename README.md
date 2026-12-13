# acedia

acedia is a desktop for authorized security work that keeps its evidence. a planner opens directions, workers run them with real tools, and every finding has to quote a recorded response before the application calls it verified. the window is native, the data stays in one local database, and nothing contacts a target unless a task says it may.

the part that existed first is the review. take a finding you wrote up, then a colleague adds a response to the same host. the quotes in your report may still match, but the report no longer describes the latest evidence. acedia marks it `stale` and leaves your triage decision alone. [the findings panel](<results/ui_snapshots/reports.png>) shows the decision, the stored text and the machine assessment side by side. reviewing this way needs no model account and makes no request.

![the tasks, exploration and chat panels in the dark theme, showing sample data](<results/ui_snapshots/dark.png>)

## how it differs from artex

acedia began as a rust implementation of the ideas in [artex](<https://github.com/BaaRai/ARTEX/tree/e847595863762a17a5772f5601dc235c467f15b2>): a task linked to its findings, and each finding linked to the evidence behind it. the two applications differ in what they run on and in how much they promise.

| | artex at the reference revision | acedia at this release |
| --- | --- | --- |
| stack | a go application with an embedded next.js interface and postgresql | nine rust crates, a [rune](<https://github.com/anomalyco/rune>) window and sqlite |
| access | a shared web interface with accounts, an authenticated api and a live event stream | one desktop on one machine, with no web interface, api or event stream |
| isolation | a server-side sandbox manager | none. agent commands stay off until you select the local development backend, which is not a sandbox |
| model access | its own configuration | a [model pool](<crates/acedia-llm/src/lib.rs>) that works as a library on its own, with its own profile file |
| evidence | stored by the server | sealed snapshots in aes-256-gcm, and a findings archive that the [standalone verifier](<crates/acedia-evidence-verify/src/lib.rs>) checks without a workspace |
| beyond artex | | a nuclei stage, a conversation with the main agent, and a stored outcome for each settled task |

choose acedia if you work on one machine and would rather not run a database server or a web panel to review a task. it also fits when someone sends you a findings archive and you want to check it before trusting it, or when you want a model pool that does not depend on another tool. choose artex if several people need the same web interface, if you need its authenticated api, or if you want to watch a session as it runs. acedia has none of these.

**acedia is not a finished replacement.** its [inventory](<docs/feature-inventory.md>) tracks 142 areas of the reference application. when this release was verified, 17 were implemented, 88 were partly done and 37 were planned. the [list of unfinished behaviour](<docs/feature-inventory.md#unfinished-behavior>) is kept with the project.

## install

you need x86_64 linux, a graphical session, [nix](<https://nixos.org/download/>) with flakes enabled, and python 3 for the inventory check.

```sh
git clone https://github.com/mitige/acedia.git
cd acedia
./scripts/install.sh
```

the [installer](<scripts/install.sh>) formats, lints and tests the workspace, builds a debug and a release binary, compares twelve interface scenes between the two byte for byte, and copies the release binaries under `~/.local` only after all of that passes. it then checks the installed copies. put `~/.local/bin` on your path and start the desktop with `acedia`.

the installer runs offline. on its first run it needs the locked nix and cargo dependencies to be in your caches. if they are not, follow [the build prerequisites](<docs/installation.md#build-install-and-screenshot-contracts>) once, then run it again. the command above was run from a fresh clone of the published repository on one machine; a download of the dependencies from empty caches was not exercised.

**upgrading from an earlier acedia build.** stop the application and [back up its data directory and original key together](<docs/installation.md#before-opening-an-existing-home>) before you open an existing home. opening a database upgrades its schema, and each release that adds stored fields writes a format that the previous build refuses to read.

## using it

- **start a task.** choose **new task** and give it a title, the company the targets belong to, and one authorized host per line. an optional objective becomes the task's first goal. the task starts with a bounded budget of 2,000,000 tokens and 4,000 turns, which you can lower or raise. [details](<docs/installation.md#creating-a-task-with-its-targets>)
- **carry lessons forward.** before a task settles, its closing round writes a short summary and a few lessons. they are kept with the outcome, and the planner of a later task in the same company reads them as data.
- **let it work.** **start** turns on an engine that advances every running task in the background. a planner opens directions and a worker carries out each one with real tools. you can pause, resume or cancel any direction, add a goal to a task that has settled, and reopen it. the engine runs only while you have it on. [details](<docs/installation.md#adding-a-direction-and-running-the-engine>)
- **talk to the task.** the chat panel is a conversation with the main agent of the selected task. it answers from what the work recorded and can add, hold back or drop a direction when you ask. it cannot change the goals, widen the scope, contact a target or record a finding. [details](<docs/installation.md#writing-to-the-main-agent>)
- **review.** requests from agents wait in the approvals panel. a receipt that failed after a tool ran is listed so you can see what changed before resuming. [details](<docs/installation.md#reviewing-operator-requests>)
- **find assets.** the assets panel of the desktop has a search field, and `list_assets` accepts a `query` for the agent. an expression such as `domain=example.com and port>8000` narrows the assets of the task's company.
- **export and verify.** `acedia task report <task-id>` writes markdown. `acedia-evidence-verify --require-bindings <archive>` checks a received findings archive without opening a workspace. the archives are plaintext, so read them before you share them.

three rules hold throughout. a task needs your explicit authorization and a declared scope before anything runs, and a model response cannot grant either. deny rules win over allow rules. a finding counts as verified only when its quotes match the recorded response, not when a model says so. one person should write to a data directory at a time.

## what is missing

- there is no sandbox. when you enable agent commands, they run on your machine as you.
- only a planner and a worker run on their own. artex's goals, retester, auto and pentest roles are not implemented.
- the nuclei stage has not been run against a real target. one test runs an installed engine against a laboratory on the same machine.
- chat has no streaming reply, and several routing rules of the reference reasoning project were not ported. the inventory lists them.
- there is no web interface, no remote access and no live view of a session.

## the interface

panels start locked in a fullscreen grid and use achromatic colours in a [dark](<results/ui_snapshots/dark.png>) and a [light](<results/ui_snapshots/light.png>) theme. choose `float panels` to drag or resize them. number keys switch workspaces, `tab` moves focus, and `super+alt+arrow` carries the focused panel to another workspace. `t` changes the theme, `l` toggles locking and `escape` cancels a gesture. the screenshots show sample data from the fixture scenes, not a live session.

## developing

```sh
nix --offline develop --command cargo test --locked --offline --workspace
./scripts/verify.sh
```

the [flake](<flake.nix>) supplies the compiler and the window libraries. the checks use local fixtures and mocks, and never contact a target. start with the [shared runtime](<crates/acedia-runtime/src/lib.rs>), which the [command line](<crates/acedia-cli/src/main.rs>) and the [desktop](<crates/acedia-ui/src/host.rs>) both call. [core](<crates/acedia-core/src/model.rs>) owns task state, the graphs, budgets and approvals. the [agent crate](<crates/acedia-agent/src/engine.rs>) runs the model turns, and the [network crate](<crates/acedia-net/src/lib.rs>) handles scoped traffic and capture. the [checkpoint](<docs/checkpoint.md>) records what each change was tested against and what it left open.

the model pool `acedia-llm` has a configuration separate from `acedia llm`. it resolves a key given as `env:name`, and an application embedding the pool can resolve `vault:name` as well. never put a key in a profile or on a command line.

the repository ships no skill playbooks or wordlists, and the application does not depend on any.

## license

agpl-3.0-only, in [license](<LICENSE>). the license text is the one used by the reference project. notices for third-party dependencies have not been assembled yet.
