# FaultWeir

FaultWeir puts OTLP traces, metrics, logs and deployments on the same incident timeline. It detects error and latency windows, links evidence across services and records advisory decisions with a separate reviewer.

## Run locally

From source use `uv sync --locked --python 3.12`. Prefix the commands below with `uv run --locked` or activate the environment. See the [operator guide](docs/operator.md) for the release wheel and instrumentation example.

```sh
faultweir init
export FAULTWEIR_INVESTIGATOR_TOKEN="$(openssl rand -hex 32)"
export FAULTWEIR_REVIEWER_TOKEN="$(openssl rand -hex 32)"
export FAULTWEIR_COLLECTOR_TOKEN="$(openssl rand -hex 32)"
export FAULTWEIR_SESSION_KEY="$(openssl rand -hex 32)"
faultweir serve
```

Use a private shell to set and transfer the tokens. Open [the incident desk](http://127.0.0.1:8050). In the source environment, run `uv run --locked python -m scripts.lab --port 8050 --db faultweir.sqlite --output lab.json` with the same collector token to produce the five synthetic lab failures. Inspect the resulting capture, trace ancestry and deployment correlation. As an investigator, submit a runbook proposal and add post-incident notes. Sign in separately as the reviewer to record a decision. Export the report from the incident.

An approved proposal records a decision in the workspace. Operators act through their existing change process. [Security](SECURITY.md) and [verification](docs/verification.md) describe the boundaries and exact checks.
