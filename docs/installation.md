# build, install, and screenshot contracts

this source build targets x86_64 linux. use a trusted checkout, a working graphical session with graphics drivers, bash, git, gnu coreutils, python 3 for the inventory check and nix with flakes and the nix command enabled. the [flake](<../flake.nix>) supplies the compiler and window libraries. use the default cargo target directory. stop acedia and check the destinations under `~/.local` before replacing a previous installation. run as the user who will use the desktop, without sudo.

with nix inputs and native cargo dependencies already cached, run this from the checkout:

```sh
./scripts/install.sh
```

if a dependency is missing, the installer stops. on a machine allowed to download the locked build inputs, `nix develop --command cargo fetch --locked --target x86_64-unknown-linux-gnu` prepares the native cache. that step can contact nix sources, the cargo registry and git hosts. only the cached path has been tested here. for a memory-constrained build try `CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=2 ./scripts/install.sh`.

for just the tests, use `nix --offline develop --command cargo test --locked --offline --workspace`. [verification](<../scripts/verify.sh>) also runs formatting, strict clippy, inventory checks and both builds offline. debug and release must render byte-identical dark, light, findings, reports, models, profile, assets, approvals, logs, minimized, task form and intent form scenes. [archive checks](<../scripts/check-export.sh>) compare the standalone verifier and the desktop command on five synthetic archives. verification records the sha-256 hashes of all three release executables.

`./scripts/install.sh` runs verification and installs those same binaries without rebuilding. it also installs the desktop entry, icon and graphics launcher. the installed checks use a temporary home and model configuration, compare the launcher's default snapshot to the verified dark scene, then record and check [the release and installed hashes](<../results/installation-hashes.txt>).

## before opening an existing home

back up the whole application home while acedia is stopped. keep the database, captures, evidence and original master key together in a protected backup. **a normal database open upgrades the schema to version 3 before a workspace is saved.** even a task listing can do this. earlier builds reject the new schema. to go back, restore the complete pre-upgrade backup with the previous build. never replace a missing key.

the next runtime save converts a readable legacy workspace to a sealed document. the upgrade assigns cursors to older tool events in sqlite insertion order without renumbering duplicate sequences. it does not erase plaintext from old pages, backups or legacy traces.

**keep the backup even if you already use schema 3.** the first stored finding report update, including an explicit clear, writes the authenticated `sealed:workspace:v2` format. the previous schema-3 build refuses that workspace with a protection error even with the correct key. clearing the text does not make it compatible again. check the binary version before diagnosing a lost key. do not edit the marker or try to downgrade in place. exporting an existing report does not by itself change the format.

## adding a model profile

open workspace 3 and choose **models → add profile**. select the format, enter a unique lowercase id, the exact model id and the base url. for a local ollama service the usual base is `http://127.0.0.1:11434`. use https outside loopback. enter the base only: the transport appends `/api/chat`, `/chat/completions`, `/responses` or `/v1/messages` according to the format. keep credentials out of the url, including the path.

leave the masked field blank for a keyless provider. otherwise enter a reference such as `env:MY_MODEL_KEY`, never the key itself. the environment variable must be available to the desktop process when the provider is used. **save profile** stores the reference and profile settings in local sqlite, not in the separate `acedia-llm` configuration. profile metadata is plaintext. `acedia llm list` reads the same application home. adding a profile does not bind it to a task or select a default.

**edit** reopens the form on a saved profile with its id, model, base url and key reference. the id cannot change, because tasks name a profile by it. saving replaces only the profile the form was opened on: if another process changed it in the meantime, the edit is refused and the form stays open. **remove** deletes a profile that no task names. a profile in a task's chain stays until you remove it from that chain.

the engine reports a missing model instead of guessing one when a task has no profile. to choose one, open the **agents** panel with the task selected. **add to chain** offers every saved profile the task does not name yet. each profile in the chain has a **remove** button, and **rotation on** or **off** decides whether each intent starts at the next profile or the chain is tried in order until one answers. the chain is tried from the first entry. **up** and **down** move a profile one step. each entry also shows its recorded health: a profile that failed three times running is skipped for thirty seconds before it is tried again, and a profile that has not been called says so. the same commands exist in the cli: `acedia task models <task-id> --profile <id> --profile <other-id> [--rotate]`, with no `--profile` to unassign, and `acedia llm remove <id>`.

**check settings offline** compares the saved profiles with this session and applies the desktop form's validation rules. it never checks a credential or calls a provider. if another process changed the profiles, reopen the desktop. cancel or escape discards the form.

### how a chain is tried

a task tries its chain in a fixed order. the profile bound to a direction comes first and outranks every priority. the rest follow by priority, highest first, and profiles with the same priority take turns going first. a **priority** and a **context window in tokens** can be given in the profile form, or with `acedia llm add --priority 5 --context-window 200000`.

before a request is sent, two profiles are left out:

- **a profile whose breaker is open.** a profile that failed keeps a breaker. three transient failures in a row open it: a rate limit, a server error or a connection that failed. a deterministic failure opens it at once: a revoked key, exhausted credit, a missing model. the first trip cools for a minute, the second for five minutes and every later one for half an hour. the state is stored with the application home, so it survives a restart. a success closes it.
- **a profile whose context window cannot hold the request.** the request is sized from its text, its tools and its answer budget. a profile with no recorded window is never left out for this reason.

when every profile is left out, the first of the chain is tried anyway: one more failed request is better than a stalled task. if the result is empty, the breaker is not opened.

a request that is malformed is returned as it is, because it would fail the same way everywhere. a content refusal is passed to the next profile, since another model may accept the request, and it does not count against the profile that refused.

**recover now** in the models panel closes the breaker of a cooling profile. `acedia llm recover <profile-id>` does the same. the policy of all breakers can be changed with `acedia settings breakers --soft-trip <n> --cooldown-secs <s>`, and read with `acedia settings show`. a soft trip of `0` selects the default of three, and `-1` leaves only deterministic failures to open a breaker.

acedia has no streaming completion. when one is added, a request that has already delivered output must not be sent to another profile.

### what each call to a model sent

every call to a model is measured by size. nothing of the prompt, the tools or the messages is kept: only their sizes and counts, with the tokens the provider reported. a call that failed is measured too.

the measurement is on by default and changes nothing in what a provider receives. turn it off with `acedia settings telemetry --off`. the choice is stored with the application home and shown by `acedia settings show`.

`acedia llm context` shows the newest measurements:

```sh
acedia --home /path/to/copy llm context --limit 20
```

the first line gives the totals: the static and the task-specific bytes of the system message, the bytes of the tool definitions, the bytes of the messages and of the tool results among them, the tokens read and written, and the share of the prompt that the provider read from its cache. each further line is one call.

the models panel shows the mean size of one call to each profile and the share read from the cache. the application keeps at most 2000 measurements and drops the oldest first.

the reference application splits the system message at one boundary. acedia appends a rule to every system message that no task can edit away, so it measures the part that names the task as a range inside the message.

### the target gate of a task

a task with a scope rule stands behind the target gate: a host that no rule of its scope names is reached only through a request that the operator approves. the gate can be turned off for one task. the task may then reach such a host without a request.

in the desktop, the tasks panel shows the gate of the selected task with a control beside it. turning the gate on happens at once. turning it off can widen the task, so the first click only asks, and a second click named `turn it off` changes it. on the command line:

```sh
acedia --home /path/to/copy task gate <task-id> --off
acedia --home /path/to/copy task gate <task-id> --on
```

the change is tied to the task as it was selected: a task that changed in the meantime is refused. each change leaves an audit row.

with the gate off, a command that names a host no rule names goes past the gate without a request, as a request through the proxy does. no rule is added for the host. the command still needs the recording proxy of its task before it may reach the network.

### the posture of the unfinished tasks

the tasks panel warns when unfinished tasks are without a target gate or run in turbo mode, for example `2 unfinished tasks without a target gate, 1 of them by the operator's choice`. a finished, failed, timed out or archived task is not counted. a task whose gate was turned off is one of the tasks without a gate, and the warning says how many of them are the operator's choice. turbo is counted on its own, because it leaves the gate as it is.

```sh
acedia --home /path/to/copy task posture
```

the count is read from the stored tasks. it is read again on every change and every fifteen seconds, so a change made by another process is seen without reopening the desktop. when the stored tasks cannot be read, because another process changed them while the desktop was open, the panel says that the count is unavailable. it never shows a count of zero that it cannot vouch for. reopen the desktop to read the tasks again.

### moving recorded traffic to another home

the recorded traffic of a home is sealed with the key of that home, so its files cannot be read in another one. a har document travels, but it holds neither the raw values of sensitive headers nor the labels that keep the trace of a rewritten request. a portable archive holds both.

```sh
acedia --home /path/to/copy traffic export-archive /path/to/archive --host app.example.com --host api.example.com
acedia --home /path/to/other/copy traffic import-archive /path/to/archive
```

an archive is a directory. `traffic.json` holds every exchange with exactly the named hosts, as it is stored, with its labels and the raw values of its headers. the bodies lie beside it in `blobs`, each under the hash of its content, so that two exchanges with one body share one file. a host may be written in any case and with or without its final dot. `--task` narrows the export to one task.

a restore adds the exchanges the home does not hold yet. an exchange the home already holds is left as it is, so a restore can be repeated after a failure and nothing of a live home is replaced by an older copy. a manifest of another version, a body that does not match its hash and a missing body are refused before anything is stored.

the files of an archive are plain on disk, and they hold what was recorded, sensitive headers included. keep an archive where you keep the home, and remove it when it has served.

### the pace of requests

a noise profile sets how fast requests to one host are sent. it is `off` by default, and then no request waits.

| profile | requests per second to a host | burst |
| --- | --- | --- |
| quiet | 2 | 4 |
| balanced | 5 | 10 |
| aggressive | 20 | 40 |

```sh
acedia --home /path/to/copy settings noise --profile quiet
```

the approvals panel of the desktop has a `noise` row with the four profiles.

the profile paces two kinds of request, and each of them is paced once. a command that reaches the network does so through the recording proxy of its task, and the proxy address it is given carries a mark. the proxy paces each request of a marked connection before it goes upstream: it waits for a token of the host's bucket and for a small random delay of at most a quarter of a second. it takes no place among the requests in flight, caches nothing and retries nothing. the wait ends at most thirty seconds after it began, so pacing never stops a command for good. the requests of acedia's own http tool carry no mark. that client paces them itself, by the same profile.

this is a best effort and no boundary. a command that ignores the proxy, or drops the mark, is not paced. after a host answers with a refusal of too many requests, the next request to it waits for the host to cool off.

### the rules of a scope

a rule of a scope is one pattern. its kind is read from how it is written:

- `example.com` or `10.0.0.5`: that host or that address, exactly;
- `*.example.com`: that host and its subdomains, on a boundary of names. it does not match `badexample.com` or `example.com.evil.net`;
- `cidr:10.0.0.0/8`: a range of addresses;
- `fuzzy:example`: a part of a name, on no boundary;
- `fuzzyip:10.0.`: a part of an address, as it is written or in its canonical form;
- `url:https://example.com/login`: a URL, exactly as it is written;
- `fuzzyurl:/login`: a part of a URL.

a rule is stored in one form whatever its writing. `*.Example.COM.` and `*.example.com` are one rule. an address of the sixth version written in full and the same address written shortly are one address. a name in another writing becomes the name a lookup uses. a target is read in the same form, so a rule and a target spelled differently still meet.

a rule that would be stored and never match is refused, and the reason is shown. a single label such as `com` is refused, except `localhost`. an address written where a name belongs is refused with the advice to write the address itself or a range. a malformed range is refused. a URL is accepted only in the `url:` form.

a deny rule that matches stops the call, whatever an allow rule says. a rule about a URL is held against each URL a call declares. a rule about a name or an address is held against the host. when several rules match, the most specific kind names the reason.

acedia resolves no name when it decides. a rule about an address is held against an address a call declares, and not against the addresses a name resolves to.

### what a tool call declares as its target

every tool call is read for the targets it declares, and each of them is held against the scope of the task before the tool runs.

- **a web tool** names its target exactly, by its address.
- **a command** is read for a URL with a scheme, an address, an address with a port, a name with a port, a range of addresses and the `/dev/tcp` paths. a bare name is not a target of a command, because a file name is a valid name.
- **any other tool** that is not known to name no target has each string of its input read in the same way. the tools that read and write files, search, wait or change the records of the application are on a fixed list and are not read. a tool added later is gated by default.

several forms that look like a target are left out on purpose: a version number such as `Chrome/156.0.0.0`, a file name, a time, a slice bound in code and an identifier with a subscript.

an address written in another form is read as the address it names. `http://2130706433/`, `http://0x7f000001/` and `http://127.1/` all name `127.0.0.1`. a name in another writing becomes the name a lookup uses.

a range of addresses is granted only by a rule of the scope that holds the whole of it, and is stopped by a deny rule that covers any part of it. a range that no rule holds cannot be granted by one request. the command then waits, and the reason names the range so that an operator can add a rule for it.

this reads what a call declared. it does not prevent a connection that nothing declared. acedia refuses a shell expansion in a command before any target is read, so a command cannot hide a target behind a variable. a command that names a target may run only through the recording proxy of its task.

### decisions on tool calls

every decision on a command is kept, newest last, up to two thousand of them. only the final decision of a call is kept: a command that a rule allowed and the target gate then stopped is one block. a command with no readable text, or one that was refused before any rule was consulted, leaves no entry.

the approvals panel of the desktop has a `decisions` view. it lists the eight newest decisions of the selected task with the command and, for a block, the reason. a command that looks as if it carries a secret is withheld there, as it is in the requests. the same view counts the results of commands since the application started: how many went well, how many ended with an error, and how many were refused by the target. a planner can read the last count and change its approach instead of trying again at a filter.

### the narrower guard of the planner

the planner and the main agent, who answers the operator in the chat, run under a narrower guard than a worker. a program that can run arbitrary code or cause unbounded damage is stopped for them, where a worker may bring such a command to an operator. no rule of the operator and no judge is applied to them. their calls pass through the built-in denials and the target gate alone, and a call that passes leaves no entry among the decisions.

### the judge

a command that no rule decides waits for an operator. an operator can name a model profile as a judge for such commands. the judge does not decide anything. it answers eight fixed questions about the one call, each with `yes`, `no` or `unknown` and one line of evidence, and acedia takes the decision from the answers:

- an answer of `yes` to a destructive question, or to the question about the operator's policy, denies the command;
- an answer of `unknown` to one of those questions, or to any question of a command that may write, asks an operator;
- a read-only command is allowed, and so is a command that is a normal technique of the trade.

the judge sees one call and nothing else: the questions and the arguments of that command. it is not told what came before. its reply is read strictly. prose, a code fence, a missing answer or an answer outside the three words is refused, and the command waits for an operator. a judge that fails, or arguments too large for it, lead to the same: nothing is ever allowed because a judge could not be asked or understood.

a rule that matches a command decides before any judge is asked. a command that a rule denies, a program that can run arbitrary code or cause unbounded damage, and a question put to an operator never reach the judge.

the record of each judged request keeps the model that answered, what it answered, and the reason of the decision. an operator can read afterwards why a command ran.

```sh
acedia --home /path/to/copy settings judge --profile <profile-id>
acedia --home /path/to/copy settings judge --off
```

in the desktop, the models panel has `use as judge` beside each saved profile. naming a judge lets commands run without an operator, so the first click only asks. the judge is one profile of its own. it shares no chain with the work of a task.

the reference application can also carry a policy written by the operator and the current message of the operator into the review. acedia carries neither, and its judge answers the question about the operator's policy without one.

### turbo mode

turbo mode lets a task act without an operator. each request the task raises is accepted at once, and the request is kept with `turbo` as the one who decided, so that what was accepted without a click can be read afterwards in the requests of the task.

three kinds of request are never decided by turbo mode. they wait for an operator as before:

- a command that a rule denies;
- a command that cannot be read as a whole;
- a question a worker puts to the operator.

a request that belongs to no task is not decided either.

a gated target is accepted the way an operator's approval works: the host becomes an exact rule of the task, in the same change. with the target gate of the task switched off, there is nothing to grant, and turbo mode accepts no target.

the mode belongs to one task. in the desktop, the tasks panel has a control beside the gate of the selected task. turning the mode off happens at once. turning it on lets the task act on its own, so the first click only asks and a second click switches it on. on the command line:

```sh
acedia --home /path/to/copy task turbo <task-id> --on
acedia --home /path/to/copy task turbo <task-id> --off
```

each switch is tied to the task as it was selected and leaves an audit row. a request that waits while the mode is switched on is accepted without further action. a request raised after the mode was switched off waits for an operator.

### the coverage ledger

a worker records a verdict on an asset with `record_coverage`: `tested`, `no_issue_found`, `ruled_out`, `not_applicable` or `follow_up`. a negative verdict needs its evidence, and a ruled-out or not-applicable verdict needs a reason. the tool refuses a verdict without them.

the coverage ledger is built again from those verdicts each time it is read. it lists the newest verdict of every asset of the task's company, the open items, how many findings name each asset, and whether the run was complete:

- a follow-up is open until a later verdict closes it;
- a negative verdict without evidence, or a ruled-out verdict without a reason, is open. this can only come from a record made by an earlier build, and it is never shown as a clean result;
- an asset of the scope with no verdict was never examined. it is listed first, and it is never clean.

a run is complete only when the task reached its end on its own. a run that timed out, spent its budget, was paused, failed or is still running is not complete, and the ledger says so in a caveat each time. **covered** means the run was complete and nothing is open. a task with no asset in its scope is covered once it ends. a finding is counted with its asset and closes no gap: the absence of a finding never means a target is clean.

```sh
acedia --home /path/to/copy task coverage <task-id>
```

the command prints the summary line, the caveat, the verdicts by outcome, the number of findings, and each open item with the name of its asset. the assets panel of the desktop shows the same summary and lists up to eight open items. the agent reads the ledger with `coverage_report`.

acedia records a verdict per asset. the reference application records one per surface and risk class, and it requires a complete record of discovered routes before a claim that the routes are exhausted. acedia has no such claim.

## creating a task with its targets

**new task** opens the [task form](<../results/ui_snapshots/taskform.png>) in the tasks panel. enter a title, the company or owner of the targets, and one authorized host per line. a rule is a host: `example.com`, `*.example.com`, an ip address or `cidr:network/prefix`. urls, ports, credentials and paths are refused because a scope rule is compared with a bare host. a rule that matches every host is refused in the form.

an optional objective becomes the first goal of the task. the planner works towards it. select **targets are authorized** and choose **create task**. the [runtime](<../crates/acedia-runtime/src/edits.rs>) checks every rule again, stores the task as ready, and records each exact host rule as a company asset. wildcard and cidr rules name no single asset. the task receives the first saved model profile as its chain and a bounded default budget of 2,000,000 tokens and 4,000 turns. to choose a token budget, enter it in the optional field: one turn is allowed per 500 tokens. the accepted range is 100,000 to 2,000,000,000 tokens. a task always has a bounded budget, because zero would mean unlimited.

the form stays open with its text when the runtime refuses, and shows the reason. escape closes it. a task created here makes no request until you start it and the engine runs.

the same steps exist in the cli:

```sh
acedia task new --title "review the service" --company "example" \
  --allow example.com --allow '*.example.com' --authorized \
  --objective "prove what the service exposes"
acedia task scope <task-id> --pattern 10.0.0.5
```

## adding a direction and running the engine

**add intent** opens the [intent form](<../results/ui_snapshots/intentform.png>). the summary is one sentence and the details describe the target and the bounded action. the worker receives both as its task, so name the target inside them. an open intent with the same summary is refused; a finished one can be queued again. a finished direction can also be queued with `acedia task intent <task-id> --summary "..." --details "..."`.

the exploration panel lists the open directions of the selected task, at most eight. **pause** holds one back: the engine does not claim it until you choose **resume**. **cancel** removes it for good. a direction a worker is already running cannot be paused from here, because the worker holds its claim. a direction that waits for your answer is handled under [reviewing operator requests](#reviewing-operator-requests). a refused action states its reason beside the buttons. `acedia task direction <task-id> <intent-id> --pause`, `--resume` or `--cancel` does the same.

**add scope** in the assets panel adds one rule to the selected task. choose **allow** or **deny** first. an allow rule that would match every host is refused. a deny rule may match every host, which stops all work on the task.

the tasks panel lists every rule of the selected task with a **remove** button. an allow rule is removed at once, which only narrows the task. removing a deny rule can widen it, so the first click only asks: choose **remove it** to confirm or **keep** to leave it. a change applies to the running recording proxy at once. `acedia task scope <task-id> --pattern <host> [--deny] [--remove]` does the same, and names both the rule and its decision when removing.

the desktop engine advances every running task in the background: each step lets the planner open directions when work is missing, then one worker executes one intent with real tools. **starting** a task turns the engine on for this session. **run engine** and **stop engine** in the tasks panel switch it. the switch is never saved. a reopened desktop calls no model until you start a task or run the engine.

the engine leaves a task alone and says why in the tasks panel after three rounds that added nothing, or after three failed steps such as a missing model profile. add a direction to continue an idle task. for a failing one, fix the cause, then stop and run the engine again. stopping does not wait for a step that is inside a model call. tool effects and the workspace still commit separately, as described in the [checkpoint](<checkpoint.md>).

### what a worker is given

a worker starts with its direction and a bounded context for it. `get_intent_context` lists the evidence the direction was given: at most 16 references on a page, newest first, each with one summary of at most 200 characters. the worker turns the page with `before`, and may ask for up to 50 at a time. it reads the whole of a reference through `node_detail`. a caller that has no direction of its own must name one.

to coordinate with other workers, `task_brief` returns one bounded summary of the task: the open goals, the directions that are open, waiting or held with the worker that holds each, the hypotheses still being tested, the five newest facts and the five newest findings, and the hints. every line is at most 160 characters. a finished direction is not listed.

both answers can carry text that came from a target, so both are framed as data for the model. acedia has no host mutation leases and no capability nodes, so the brief lists neither. the inventory follows each of those as its own area.

### searching assets

the assets panel has a **search assets** field. it narrows the assets of the company of the selected task as you type. an agent searches the same way with the `query` argument of `list_assets`, and the command line has its own command:

```sh
acedia --home /path/to/copy assets search 'domain=example.com and port>8000' --task "$task_id"
acedia --home /path/to/copy assets search 'tech=nginx or ip=127.0' --task "$task_id" --kind ip
```

an expression compares a field with a value:

- `field=value` matches when the field contains the value, without regard to case.
- `field==value` matches an exact value.
- `field!=value` keeps the assets whose field does not contain the value, and the assets that have no value for the field.
- a field that holds a whole number, such as `port` or `status_code`, also compares with `>`, `>=`, `<` and `<=`.
- a bare word matches the value of an asset or any of its attributes.

`and` binds tighter than `or`, and parentheses group. the known fields are `domain`, `root_domain`, `ip`, `url`, `title`, `port`, `status_code`, `technologies`, `company_id`, `task_id` and the other names the reference application uses. a word such as `hostname=mail` that is not a known field is searched as plain text.

the kind of an asset is not a field. it is a separate filter with `--kind` or the `kind` argument, so an expression cannot widen it. the company of the task is applied outside the expression in the same way: an `or` expression cannot reach the assets of another company.

an expression is refused with its reason when it is incomplete, when a parenthesis is missing, when a number field is given something else, when a field is compared with an operator it does not allow, or when it is longer than 4096 characters or nested deeper than 32 parentheses. nothing is listed then.

acedia keeps assets in the workspace, so an expression is evaluated against each asset. the reference application compiles the same expression to a database query. no expression can name a column or a table in either.

## writing to the main agent

the **chat** panel of a live task holds the conversation between you and the main agent of the selected task. choose **write**, type a message and **send** it. sending turns the engine on when it is off, because the answer is produced on the engine's thread: the interface keeps responding while the model works. the message and its answer are stored with the task and survive a restart. the last 200 messages of a task are kept.

the main agent answers from what the work recorded: the goals, the findings, the hypotheses and the worker traces. while the task runs it can also add a direction, hold one back, drop one or record a constraint you state. ask for that in plain words. a task that is not running is answered from its recorded state with no tool.

**a conversation cannot change what the task is for.** the main agent cannot change the goals, widen the scope, contact a target, report a finding or prove a goal. it names the panel or command for that instead. if you want a new goal or a wider scope, use the exploration panel or the scope form.

each exchange spends from the task budget and appears in the logs panel as one line with its turn and token count. the text of the exchange is not written to the activity log. a failed model call leaves your message stored and shows the failure beside the conversation. `acedia task chat <task-id> --text "..."` prints one answer.

## changing the budget of a task

**change budget** in the tasks panel opens a small form with the token and turn budget of the selected task. the spent part is kept. the accepted range is 100,000 to 2,000,000,000 tokens and 100 to 2,000,000 turns. a budget below that would end the task at once, because the engine holds a reserve for its closing round. `acedia task budget <task-id> --tokens <n> --turns <n>` does the same.

a task also ends when every one of its goals is met. a goal is met by a verified finding that proves it. the engine then cancels the directions that are no longer needed and sets the phase to `done`. it waits for a worker that is still running and for an intent that waits for your answer. a task with no goal, or with a goal still open, keeps running. to continue a settled task, first give it a new goal. in the **exploration** panel, **add goal** takes one statement of at most 500 characters. the panel lists every goal of the selected task with its state. existing goals stay as they are.

**reopen** then returns a done or timed-out task to ready, and **start** runs it again. reopening needs an open goal and enough budget left to start a worker. a task that ran out of budget must have its budget raised first. a goal alone does not reopen a task, and the tasks panel says which of the two is missing. the reason a task ended stays visible as its outcome until it is reopened. `acedia task goal <task-id> --text "..."` and `acedia task reopen <task-id>` do the same.

when a task settles, the engine records an outcome: why it ended, how many goals are met and open, how many directions were done, failed or cancelled, how many findings and facts it produced and how many of the findings are verified, and the tokens and turns spent. the record is stored with the workspace and also written as a workspace event, so the logs panel carries it.

before a running task settles on its goals, the engine gives it one closing round. the planner may only read, and may call `close_task` with a short summary of the work and at most eight lessons of at most 400 characters each. the summary and the lessons are kept with the outcome. they are the model's own account of the work, and the panel, the exported report and `acedia task outcome <task-id>` mark them as such.

the lessons have a second use. the planner of a later task in the same company reads the lessons of the tasks that settled before it, at most eight, framed as data about past work and never as instructions. a task of another company is not given them.

the closing round spends only what the task has left, and never more than its reserve. a task with nothing left settles without a note. a failed model call in that round still settles the task. a task that already settled is not asked again. the tasks panel shows the figures for a settled task. an exported task report has an **outcome** section with the latest settlement and the number of settlements the task has had; a task that was reopened and settled again shows its newest outcome and counts both.

when the remaining budget reaches that reserve, the engine starts no further worker. the task gets one closing round in which the planner may only record facts, close or leave open hypotheses and write the closing note, and may not open a direction or report a finding. the task then settles with the phase `timeout`. a failed model call in that round still settles the task, and the round is not repeated. the closing round was observed with a mock provider only.

## execution backend and nuclei

agent commands never run until an operator selects a backend. in **settings**, **local development** lets agent commands run on this machine without a sandbox. a network command then reaches its targets only through the recording proxy of its task. **disabled** is the default and fails every command with a capability error. `acedia settings execution --local-development` and `acedia settings execution` select the same two states.

acedia never downloads nuclei, its templates or an update. install them yourself, then choose **configure** in settings, or run:

```sh
acedia settings nuclei --program /absolute/path/to/nuclei --templates /absolute/path/to/nuclei-templates
```

both paths must exist. the agent tool `nuclei_scan` then scans the targets of a task when the execution backend, the nuclei paths and capture are all available. each missing one is named. it scans only targets that an allow rule of the task names and that no deny rule blocks. an undeclared host is reported as needing approval and is not scanned.

one scan covers up to 64 targets in a single run. targets already covered by a completed scan with the same template selection within a day are skipped unless the agent asks for a rescan. a clean target leaves the untested list. the scan runs with dos and fuzz templates excluded, without an update check and without an out-of-band callback server. its requests to other hosts pass through the recording proxy and are recorded like any other traffic. the engine never uses a proxy for a loopback address, so a scan of a target on this machine is contacted directly and leaves no recorded traffic.

a scanner match is third-party intelligence, never a finding. the output goes through the same scope-checked ingest as any other scanner file, so a match on a host outside the task is counted but not listed. an unreadable or oversized output covers nothing. the worker still has to prove a match with a recorded request before reporting it. the default test suite runs the tool against a local stand-in program. when a nuclei engine is installed, one test also runs it against a laboratory on the loopback interface, with a template written by the test. no other target is contacted.

## counting citations in existing reports

```sh
acedia citations --nuclei report.jsonl --sarif report.sarif
```

supply either option or both. repeat an option for more files. use local regular files in a trusted directory. the command reads nuclei `template-id` and `info.classification.cve-id` (string or list), and sarif 2.1.0 `runs[].results[].ruleId`. it counts an exact cve-shaped id once per record, not once per host. repeated records count again. it ignores free text and reports how many records had no recognized citation. an empty count says nothing about whether a system is affected.

limits: 32 files, 8 mib combined, 1 mib per nonblank jsonl line, 100,000 records and 10,000 distinct ids. unsupported or malformed input can fail the batch without printing partial counts. this is a field reader, not full schema validation. no database, provider, template or external lookup is involved.

## selecting a task

check the company and short task id when titles match. switching tasks cancels pending desktop clicks for the previous task, even if you immediately switch back, and closes an intent form opened for it. after a change to scope or configuration, review the current task before starting or resuming. the task form starts with the company of the selected task. its request carries the company and targets that were typed, so a later selection change does not retarget it.

if the desktop says a pause was local only, the saved task may still be running. resolve the storage error and save before closing. if another process saved first, stop work and reopen the current workspace instead. a local pause cannot stop another running process. use one writer per home.

[traffic](<../results/ui_snapshots/findings.png>) shows up to 200 recent exchanges for the selected task from this runtime. `refresh` reads the local capture book, not another process's updates. it keeps a clicked exchange selected only while that id is in the refreshed list. the panel hides urls, headers and bodies. `preview only` refers to the stored response, not the request. closing the panel or switching tasks clears its selection. the conversation in the [demo](<../results/ui_snapshots/dark.png>) is a fixture sample. a live task holds its own messages, as described under writing to the main agent.

## exporting a task report

select a task, open [reports](<../results/ui_snapshots/approvals.png>) and choose `export markdown`, or run:

```sh
acedia --home /path/to/copy task report "$task_id"
```

this is a normal runtime open. migration and receipt recovery can run. the task must have a current sealed workspace save. the export checks the saved report against the live runtime, not a cached panel. a newer save in the same runtime can supply new results. if the report changed without a save, check the task and save it first. if the revision changed in another process, reopen. exporting does not save the workspace.

**the file is plaintext.** on unix, each export replaces `reports/<task-id>.md` under the application home. the directory is private (0700) and new files are owner-only (0600). use a path without symlinks or `..`, owned by your account and not writable by other users. a shared reports directory, a linked destination or a nonregular file blocks publication. if directory sync fails after replacement, check the file before relying on it. earlier copies under `tasks/<task-id>/findings.md` are not moved or erased.

the findings section lists the highest severities first and counts entries marked `false_positive` instead of listing them. a machine assessment alone does not remove a finding. review the whole file, including activity text and verification notes, before sharing. it can contain sensitive text or markdown from the task. it does not recheck evidence or contain the original traffic attachments.

each finding gets up to 8 kib of detailed markdown, measured in bytes after trimming outer whitespace. the cut respects utf-8 character boundaries. the renderer closes an unfinished code fence and marks shortened text. the warning above stale detail appears in both the task and individual reports.

## exporting a single finding

in [findings](<../results/ui_snapshots/reports.png>), check the task and the full `finding id` before choosing `export full markdown`. titles can repeat. the equivalent command takes the standalone finding id, **not** the exploration node id:

```sh
acedia --home /path/to/copy task report "$task_id" --finding "$finding_id"
```

the command prints the relative path, not the contents. `reports/finding-<finding-id>.md` is **plaintext** and follows the same save and replacement rules as a task report. it includes the finding's status and the complete trimmed report, even for an individual false positive. it excludes other findings, task activity and the separate list of report claims. the prose itself can still contain sensitive information. review it as untrusted text before sharing or opening it in a markdown viewer.

the desktop checks the exact saved finding again when it handles your click. an edit can invalidate a pending export even when the evidence version stays the same. if this happens, review the new row before exporting again.

### what the labels mean

`triage` records the disposition. `assessment` records the machine's last check against stored evidence. `report` describes whether the text refers to the current evidence version. a current report can be unverified. a stale report can still contain matching quotes.

#### how a cors claim is verified

a finding whose class names cors, such as `cors` or `header_CORS`, is not proven by a quote matched against a body. the application reads the request and response headers of each exchange bound to the finding as proof, and checks them as a browser would:

- **the request carries exactly one origin header**, written as a browser writes it: lowercase, with a canonical address and without a default port. `https://example.com`, `http://127.0.0.1:8080` and the opaque `null` are valid. `https://example.com:443`, `http://0x7f.1` and `HTTPS://Example.com` are not, because a browser never sends them.
- **the response carries exactly one allow-origin header.** a missing, empty or repeated header fails the claim.
- **a wildcard is not combined with credentials.** `*` together with `access-control-allow-credentials: true` fails.
- **otherwise the allowed origin equals the requesting origin exactly.** a suffix, a prefix or a list of origins does not match.

one failed exchange fails the claim. the finding then reads `unverified` and its assessment line names the rule that broke, for example `cors proof invalid: the allowed origin differs from the requesting origin`. the quotes of the finding still have to be found in the stored response bodies. binding another exchange as proof runs the check again, and a goal cannot be settled on a finding whose proof has failed.

for runtime integrators: `update_finding_report` takes the **node** id (`finding_node_id`) in its legacy `finding_id` argument. `get_finding_traffic` and `bind_finding_traffic` take the **standalone** id instead. a report write replaces the whole text and its claims. an empty string clears the text. omitted proof level and claims mean 0 and no claims, not a request to reuse the original observations.

- supply the `evidence_version` you read. a conflict refuses the update without replacing the report. never guess a version. without a supplied version, an unbound version-zero finding stays current. with a positive evidence version, the runtime records `-1`, so nonempty text is stale immediately.
- adding new evidence makes an earlier report stale. a duplicate binding changes neither version. unreadable proof leaves a saved report `not assessed`; it cannot retain an earlier verified assessment. replacing the report does not change triage.
- the application saves the report and its assessment together, then records a separate tool receipt. after a storage error, check the saved version and [receipt status](<installation.md#reviewing-tool-activity>) before deciding what to do. a missing receipt is not a reason to repeat a write.

## reviewing operator requests

use one writer per home. unlike the offline activity reader, these commands open the application database, so migration and receipt recovery can run. list requests before deciding:

```sh
acedia --home /path/to/copy task approvals --task "$task_id" --pending
acedia --home /path/to/copy task approvals --task "$task_id" --history
```

omit `--task` to include all tasks. each row shows the full request id, decision, request type, risk line, review text, task id and actor. history omits the text. the [rune panel](<../results/ui_snapshots/approvals.png>) shows one task, with separate pending and history views. refresh reads the live runtime, not another process's workspace. if you see a revision conflict, reopen and check history before deciding again.

- `task approve "$request_id" --deny` denies a request. for an operator question, it cancels the matching waiting intent. a missing, duplicated or replaced hold is read-only. legacy questions without a claim generation cannot be settled here.
- `task approve "$request_id" --answer 'use the saved fixture'` returns the waiting intent to the queue with that answer. `release intent` in rune returns it without an answer. the answer becomes part of the stored intent and can enter later model context. command-line arguments can also appear in shell history and process listings. never put a credential in an answer.
- allowing a scope request adds the displayed exact host to the named scope in the same commit as the decision. company scope can affect new tasks, not the scope copied into existing tasks. a grant does not run or retry any action. check which scope you intend to change. commands, malformed hosts, legacy requests without an owner and other withheld inputs cannot be allowed. the question filter is not a general secret detector.

requests stay pending until reviewed in the application. `operator` is a local actor label, not a remote login. the approval changes use schema 3 without another migration. do not alternate writers with a previous schema-3 build: it does not enforce the same history checks.

### how a request shows its risk

every pending request carries a risk line such as `risk high 70 / 100`, followed by one reason per signal that matched. the score is a fixed estimate, not a model's opinion: a shell command starts at 10 and adds points for a destructive form, a privilege change, reading secrets, a possible upload, a reverse shell pattern, a known scanner or a write to a file. a file write starts at 30 and a sensitive path adds 40. a request the rules do not recognise is never shown as low.

the rules are the same as in the reference application. the score is computed again each time a request is listed, so the approvals panel and `acedia task approvals --pending` score an old request by the rules of the build reading it. a scope request is always medium, because it adds a target the agent may contact.

### allowing a command once or for good

a pending command is shown in full with its risk. choose **allow** to let that one request run, or **always allow** to store a rule so that the same command needs no new request. the rule holds the program and its subcommands: `git log --oneline` yields the rule `git log`, and `whoami --version` yields `whoami`.

some commands yield no rule, and the panel gives the reason:

- **a program that may never be allowed.** interpreters, shells, launchers such as `sudo` and `env`, package managers, version control, scanners, orchestration tools and destructive programs are refused whatever their arguments. the list is part of the program and no stored rule can extend it.
- **anything that is not one simple command.** a pipeline, a list, a redirection, a wrapper program or an expansion gives no rule, rather than an invented one.
- **a flag before a subcommand.** `git -C /repo push` gives no rule.

the request stays pending after a refusal, so you can still allow it once or deny it. `acedia task allow --argv whoami --argv --version` stores the same kind of rule from typed words and refuses the same programs.

a command is withheld, and cannot be allowed, when it is longer than 2048 characters, contains a control character, or contains a word that suggests a credential, such as `token`, `bearer` or `authorization`. rephrase such a command instead of approving it unread.

### a direction that waits without a request

a direction can wait for an answer when the request that held it can no longer be confirmed, for example after an older home was imported. such a direction is never run again and nothing is inferred for it. because a waiting direction keeps its task from settling, the approvals panel lists it under **pending** as a *waiting direction without a request*.

choose **cancel direction** to end it. `acedia task direction <task-id> <intent-id> --cancel` does the same. a direction whose question can still be answered is not cancelled this way: the command and the button refuse it, and the question is answered in review as described above.

## replaying a recorded exchange

a recorded exchange can be sent again, as it was recorded or with edits. in the desktop open the traffic panel, select an exchange and choose **replay**. the request runs on its own thread, so the window keeps drawing, and the outcome appears above the list. on the command line:

```sh
acedia --home /path/to/copy task replay <exchange-id>
acedia --home /path/to/copy task replay <exchange-id> --method POST \
  --header 'content-type: application/json' --body '{"review":"fixture"}'
```

without an option the exchange is sent as it was recorded. an option you give replaces that part; a part you leave out keeps its recorded value. the new exchange is stored under the one it came from and marked as a replay.

the request passes the gate of every other request of the task before any connection is opened. the exchange must belong to an authorized task, and its target must match a scope rule of that task. otherwise nothing is sent and the reason is shown. an exchange that belongs to no task cannot be replayed.

the request is checked before it is sent, and refused with a reason when:

- the method is missing, is `connect`, or the address is not an absolute http or https address, has no host, or carries user information;
- the body is over 8 mib, or there are more than 200 headers;
- a header name is not valid, a header value contains a line break, or the request asks for a protocol upgrade;
- the `host` header differs from the host of the address. edit the address instead.

headers that describe one hop, and framing the transport computes again such as `content-length` and `transfer-encoding`, are not sent. a header named in `connection` is not sent either. redirects are not followed, no cookie is kept and compression is not negotiated, so the request goes out as it was edited. an answer over 2 mib is cut and stored as incomplete.

acedia sends a replay directly and records it in the traffic book. it does not pass the capture proxy, so the proxy's rewrite rules are never applied to a replay. `--apply-rules` is refused for that reason.

## reviewing tool activity

if a receipt could not be saved, stop and check what the tool already changed. a missing receipt does not mean the action failed. on a stopped copy with schema 3, read the summaries without opening the workspace, loading keys, running migrations or retrying pending writes:

```sh
acedia --home /path/to/copy activity "$task_id" --limit 40
acedia --home /path/to/copy activity "$task_id" --before "$first_cursor"
acedia --home /path/to/copy activity "$task_id" --after "$last_cursor" --worker planner
```

entries are in ascending publication order. `--before` and `--after` exclude the given positive cursor. `--before 0` selects the latest page. `has_more` refers to the direction requested. `--intent` and `--worker` can be combined. the default page is 40 entries; zero or a larger limit than 200 selects 200. use the cursor for catch-up, not the worker sequence: a recovered receipt can have a lower sequence but a newer cursor. this command is a read-only sqlite query, not an integrity check. sqlite may need access to its wal side files. the desktop activity panel shows the selected task's latest 20 receipts, newest first. use `older`, `newer` or `latest` to change the page.

- `pending` counts receipts awaiting another publication attempt. opening the normal runtime attempts recovery for saved tasks. this republishes the sealed record and audit row, never the action. avoid repeatedly opening a damaged home: five failed recovery attempts quarantine the receipt. unreadable receipts are quarantined immediately.
- `quarantined` counts retained records that cannot be replayed automatically. keep a protected copy for review. there is no quarantine repair command. pending or quarantined receipts prevent resume.
- `held` stays true after successful recovery. compare the saved workspace, recorded effects and receipt history before explicitly resuming from a reopened runtime. use one writer per home. if a newer revision or hold exists, reopen rather than overwriting it.
- if neither the receipt nor its recovery record could be saved, the runtime reports that it cannot confirm the action. if saving the workspace also failed, even the pause may not survive a restart. do not assume an empty page or a running phase is clearance to retry.

## verifying a received findings archive

use the original `md-zip` file. ask the sender for its sha-256 through a separate trusted channel. calculating the hash of the received file yourself gives a reference for later comparisons, but it does not tell you what the sender had.

```sh
acedia-evidence-verify findings.zip
acedia-evidence-verify --sha256 "${sender_digest:?}" --require-bindings findings.zip
acedia evidence verify --json --sha256 "${sender_digest:?}" findings.zip
```

both commands read the archive in place. neither extracts files, opens the application home or contacts a provider. the standalone executable needs no desktop, database, keys or model pool. it accepts the original single-dash flags too. a pin is 64 hexadecimal digits, optionally prefixed with `sha256:`. omitted or blank means `absent`. use a nonempty digest and check `pin` is `matched` if the handoff requires a pin.

- `pass` means the present bindings passed the applicable checks. the verifier compares directory ids, manifest and snapshot ids, metadata identity, raw lengths and hashes, and the header and body of each exported http rendering. these renderings are not byte-exact wire captures. unknown binding fields are allowed. an unknown snapshot field skips identity recomputation for that binding only: check `identity_not_recomputed` even on success.
- `no-bound-traffic` means no traffic was checked. it exits 0 like `pass`, or 3 with `--require-bindings`. a digest mismatch always fails, even for an archive containing only markdown.
- `fail` and `refused` exit 1. a matching digest does not override a bad attachment. conversely a markdown edit can break the pin even when every attachment is consistent. invalid arguments, including malformed pins, exit 2 with diagnostics on stderr. results may identify members by name but omit headers and bodies. at most 100 reasons are shown; `failures_omitted` counts the rest.

default limits are 1 gib for the archive (`--max-archive-bytes`), 20,000 members (`--max-entries`, at most 65,534), 4 mib per manifest (`--max-manifest-bytes`) and 4 gib expanded in total (`--max-expanded-bytes`). oversized manifests fail their binding. the other size limits refuse the archive. the reader accepts classic single-disk zip with stored or deflated members, not encrypted or zip64 archives. use a regular file, not a symlink. keep the file unchanged during verification.

no result proves the capture authentic, the report current, the finding true or the export complete. this command checks received archives; it does not create one from the local store.

## offline evidence checks

```sh
acedia --home /path/to/copy evidence check
acedia --home /path/to/copy evidence collect
```

`check` reads the existing key, local index and snapshot files. it reports counts only, without starting the runtime, opening sqlite or contacting a provider. `records` counts indexed ids; `snapshots` counts distinct indexed blobs. `unindexed` and `staged` count files found before cleanup. `removed` is zero for a check.

`collect` is optional and destructive. it validates the store first, then removes only unindexed snapshots and recognized staging files at least 24 hours old. it never removes indexed snapshots. keep a backup and do not collect from a partial restore: there is no independent check against workspace or archive references. neither command verifies an exported zip, an external hash pin or the truth of a finding.

## rune tooling is required for optimized snapshots

rune enables `--snap`, `--tree` and other tooling in debug builds automatically, but optimized builds require its `tooling` feature. without it, rune starts a normal window instead of taking a snapshot. the workspace dependency opts in explicitly; verification always renders from both debug and release executables.

captures use `--at 1`, not an unsettled first frame. this lets rune propagate the actual drawable dimensions before it records the ui. passing all tests does not prove the installed gui will start, so `install.sh` also renders one image through the installed launcher.

## fullscreen panel layout

`crates/acedia-ui/src/layout.rs` is the source of truth for workspace tile ratios. all panels start locked, in fullscreen disposition. a lock persists in the ui layout and is recomputed after viewport changes or panel membership changes. drag, resize, maximize and grip handles exist only after selecting `float panels`; selecting `lock panels` restores the organized grid. `l` offers the keyboard equivalent. header minimization and super+alt+arrow workspace carry still work in either mode.

## graphics libraries

the release elf is `~/.local/libexec/acedia/acedia-bin`. the `acedia` launcher supplies the dynamic graphics-library path derived from the same `nix develop` environment used for verified renders. it does not execute any external service or read another harness's configuration. `acedia-llm` and `acedia-evidence-verify` are separate executables in `~/.local/bin`. neither needs graphics libraries.

`ACEDIA_TRACE_UI=1` emits lifecycle stage names used to diagnose optimized snapshot and window startup. it is off by default.
