# Simulated onboarding

The simulated fulfillment service depends on pricing and a SQLite reservation writer. Its on-call team needs evidence that local failures affect real user-facing routes. Ask the service owner how traffic, trace propagation, structured change records and metric reporting differ across environments. Check whether the traces cover low-traffic routes and which error status the owner treats as service failure. Identify a reliability owner, investigator, independent reviewer and reporting owner.

Install the collector in an isolated service workspace. Connect an authorized local OTLP exporter and confirm each signal and version field. Establish a baseline on the healthy route and review incident thresholds with the owners. Run contention, failed dependency, high latency, a failed version and partial degradation. Capture the event window, trace the first affected request, compare observed edges, then propose an advisory response. Have a reviewer inspect the evidence and record the rationale. Verify replay after a late arrival. Hand off the backup, exporter rejection monitoring, window sizing and incident export procedures.

## Interview preparation

A short explanation can start with the event-time and receipt-time distinction. For a two-minute demo, show a dependency span in the affected request, the timestamped release evidence and a controlled proposal. Explain why a temporal association stays a hypothesis until a human validates it.

| Question | Design point |
| --- | --- |
| Why store receipt sequence? | A saved capture can be reconstructed even after earlier event times arrive late. |
| How are retries handled? | Exact identity and payload checks enforce idempotency and reject conflicts. |
| How is the dependency map built? | Parent IDs connect actual spans from different services. |
| Which time chooses the rule bucket? | UTC span completion timestamp. |
| How is P95 defined? | Nearest rank over actual server-span durations. |
| Can histogram P95 replace it? | Histogram aggregate intervals provide additional context. |
| Is a deploy adjacent to errors causal? | Timing supports correlation and remains a hypothesis. |
| What does the lab measure? | Synthetic detection, supported hypotheses and elapsed pipeline time. |
| Why keep remediation advisory? | Workspace identities and evidence can support approval within existing controls. |
| How does partial ingest recover? | A transaction rolls back the complete failed batch. |

Review `otlp.py`, `analysis.py`, `store.py` and the real lab driver. Independently verify the telemetry counts, healthy control and replay from the verification command.
