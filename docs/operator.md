# Install and operate

Verify release checksums and install the wheel into a private environment.

```sh
shasum -a 256 -c SHA256SUMS
uv venv --python 3.12
uv pip sync --require-hashes faultweir-runtime.txt
uv pip install --no-deps faultweir-0.1.0rc1-py3-none-any.whl
source .venv/bin/activate
```

Create a database with `faultweir --db PATH init` and serve with the three independent credentials and session key from the README. Give collector credentials only to the exporter, investigation credentials to an analyst and review credentials to a separate reviewer. Generate the session key separately from each role credential. Restart with a fresh session key when rotating web credentials. Each service remains bound to IPv4 loopback.

## Connect telemetry

Configure an OpenTelemetry SDK or Collector with the OTLP HTTP/protobuf exporter. Set the base endpoint to `http://127.0.0.1:8050`, send the collector bearer credential in the `Authorization` header and provide a stable `service.name` resource attribute. Emit server spans with `http.route`, correct timestamps and status. Propagate trace context across HTTP calls and set trace and span identifiers on correlated logs.

Post deployments as OTLP logs with `event.code=deployment`, revision under `deployment.version` and state under `deployment.status`. Metrics accept gauges, sums and explicit histograms. The collector commits a complete batch or rejects it. A retry of the same stored identities is idempotent. Track client rejection and retry responses during integration. See the [OpenTelemetry transport](https://opentelemetry.io/docs/specs/otlp/).

## Investigate and recover

Use Capture window for the latest observed two hours, or specify nanosecond UTC start and exclusive stop on `faultweir capture`. Set policy window, sample floor, failure rate and P95 threshold through CLI switches. The accepted range contains up to 5,000 observations. Reduce the interval when capture rejects a larger dataset. A report pins the source receipt sequence. `faultweir replay SCAN` uses the saved policy, time range and cutoff. Compare a new capture to include late telemetry.

Attach proposals to relevant runbooks and record impact and follow-up notes. The incident report exports facts, correlations, hypotheses, reviewer decisions and operator notes as JSON.

To back up a stopped workspace, preserve the database and companion WAL files together. Use SQLite backup for a live workspace. Validate restoration using replay. A match requires both the original analysis document and the scan ID derived from its time window, observation cutoff, policy and analysis. Retain scan IDs separately so you can compare them after a restore. Archive historical workspaces under local retention policy before disk or query limits are reached. Record credentials outside the export.

Detection uses span data and fixed UTC buckets. Sparse traffic, incomplete spans, version overlaps and timestamps near bucket boundaries can affect detection. Aggregated metric intervals provide context. Hosted or cross-platform coverage remains to be checked. The product makes no control-plane changes.
