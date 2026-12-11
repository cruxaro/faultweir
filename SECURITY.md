# Security

This workstation product assumes a single local trust domain with restricted OS access. Use independent collector, investigator and reviewer tokens. SQLite files start private. The receiver enforces the loopback Host, bearer authentication, protobuf and gzip caps, attribute allowlists and a bounded batch. The UI uses signed Strict SameSite sessions, CSRF tokens on writes, escaped output, and a restrictive CSP.

Observed service messages can contain private strings. Configure exporters to exclude real secrets, headers and proprietary payloads. The collector retains only selected attribute values and a bounded log body. The workspace and its exports remain private. Review credentials are separate from collector and investigator credentials. A filesystem owner remains responsible for provisioning and storage integrity.

No proposal executes commands or connects to operational systems. Submitted notes and telemetry stay data. Treat recommendations as advisory and follow authorized change-management procedures.

Unsupported instrumentation includes OTLP JSON and gRPC, profiles, exemplars, exponential histograms and arbitrary attributes. Received data can be sampled or incomplete. Isolate the service from untrusted users, monitor exporter drops and reject oversized payloads at source. Report suspected vulnerabilities privately to the workspace owner.
