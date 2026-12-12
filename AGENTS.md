# acedia implementation invariants

- the application and its direct runtime are rust; do not introduce javascript, next.js or python services.
- read the current pinned census before adding a subsystem. never reduce the feature inventory to an earlier partial implementation.
- no dsh coupling, plugin registration, dsh configuration changes or shared dsh credentials. the llm pool must stay independently usable.
- every network operation initiated by an agent needs an explicitly authorized task and scoped target. tests use local fixtures or mocks, not third-party targets.
- no implicit public search, callback, dns, update, telemetry or model-discovery request is made at startup.
- use the magi ui anchor: full lowercase, achromatic oklab in both modes, no hero or status line, no duplicate panel title, eyebrow, panel meta or middle-dot separator.
- panels are floatable, draggable, minimizable and resizable. super+alt+arrow carries between creating workspaces. escape restores the gesture origin.
- snapshot scenes must never read live user sessions, initialize network providers or write production state. demo data is visibly marked fixture-derived and is not used as live telemetry.
- do not claim a feature works because its catalog row or ui panel exists. require a code path and observed tests; list missing behavior in the inventory rather than presenting stubs as complete.
- keep credentials out of logs, snapshots and durable memory. persist them by a sealed vault reference or environment name; ui views are masked.
- optional integrations return an explicit capability error until configured. capture-once connections fail closed if no required recording or egress link exists.
- all new source files use `#![forbid(unsafe_code)]` unless an isolation mechanism has a justified local exception.
- run the relevant tests after every change and the complete suite before marking a feature implemented.
