# Architecture

FaultWeir begins with symptoms observed in request spans. Store each OpenTelemetry span, log and bounded metric point before investigating. Exact trace and parent identifiers support trace inspection and service edges. Services, timestamps and event codes join structured observations with deploy events. Group root server spans by route and fixed UTC windows. Keep original evidence IDs in all derived records.

Windowed rules distinguish an observed signal from a correlated change and an unverified hypothesis. No language model interprets telemetry or runs commands. Detection policy belongs to a versioned algorithm and a frozen time range. Each captured query records a receipt sequence cutoff so a replay can read the same append-only source, even after late arrivals. An independent new analysis can include newer evidence. Analysts can approve advisory proposals using independently provisioned reviewer identity. The application has no remediation execution path.

Use SQLite WAL for simple atomic imports and offline replay. The receiver accepts binary OTLP/HTTP with bounded identity and gzip payloads. Metrics retain supported gauge, sum, and histogram series instead of inferring request-level latency from aggregate percentiles. The response distinguishes a successful complete write from a rejected batch.

- [OTLP protocol](https://opentelemetry.io/docs/specs/otlp/)
- [OpenTelemetry trace data model](https://opentelemetry.io/docs/specs/otel/trace/data-model/)
- [OpenTelemetry metric data model](https://opentelemetry.io/docs/specs/otel/metrics/data-model/)
- [Google SRE monitoring, symptoms and causes](https://sre.google/sre-book/monitoring-distributed-systems/)
- [SQLite locking](https://sqlite.org/lockingv3.html)
