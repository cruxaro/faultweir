from collections import Counter, defaultdict
from dataclasses import dataclass
from math import ceil

from .otlp import NS_PER_MS, NS_PER_SEC, InputError, digest

RULES = {
    "db.busy": (
        "Database writer contention",
        "db-contention",
        "Check the implicated writer and transaction duration.",
    ),
    "dependency.unavailable": (
        "Downstream availability loss",
        "dependency-outage",
        "Check downstream health and the circuit-breaker state.",
    ),
    "handler.slow": (
        "Handler latency increase",
        "latency",
        "Inspect slow spans and compare resource saturation.",
    ),
    "deployment": (
        "Deployment-associated degradation",
        "failed-deployment",
        "Check change validation and compare version-specific error rates.",
    ),
    "region.degraded": (
        "Partial regional degradation",
        "partial-degradation",
        "Compare affected and unaffected region evidence.",
    ),
}
RUNBOOKS = {key: {"title": title, "proposal": proposal} for title, key, proposal in RULES.values()}
RUNBOOKS["triage"] = {
    "title": "General service triage",
    "proposal": "Confirm impact, find the earliest failing span and check recent changes.",
}


@dataclass(frozen=True)
class Policy:
    bucket_seconds: int = 30
    min_samples: int = 4
    error_percent: int = 25
    p95_ms: int = 85

    def __post_init__(self):
        if (
            not 1 <= self.bucket_seconds <= 120
            or not 2 <= self.min_samples <= 200
            or not 1 <= self.error_percent <= 100
            or not 1 <= self.p95_ms <= 100000
        ):
            raise InputError("invalid incident detection policy")


def analyze(events, policy):
    width = policy.bucket_seconds * NS_PER_SEC
    batches = defaultdict(list)
    traces = defaultdict(list)
    for row in events:
        if row["trace"]:
            traces[row["trace"]].append(row)
        if row["kind"] == "span" and row["body"]["span_kind"] == 2:
            route = row["body"]["attrs"].get("http.route", row["name"])
            if not isinstance(route, str):
                route = row["name"]
            batches[(row["service"], route, row["at"] // width)].append(row)
    edges = Counter()
    for items in traces.values():
        span_index = {row["body"]["span"]: row for row in items if row["kind"] == "span"}
        for row in span_index.values():
            parent = span_index.get(row["body"]["parent"])
            if parent and parent["service"] != row["service"]:
                edges[(parent["service"], row["service"])] += 1

    incidents = []
    for (service, route, bucket), sample in sorted(batches.items()):
        if len(sample) < policy.min_samples:
            continue
        sample.sort(key=lambda row: (row["at"], row["id"]))
        durations = sorted(span["body"]["duration_ns"] for span in sample)
        p95 = durations[ceil(len(sample) * 0.95) - 1]
        failed = [span for span in sample if span["body"]["error"]]
        error_alarm = len(failed) * 100 >= policy.error_percent * len(sample)
        latency_alarm = p95 >= policy.p95_ms * NS_PER_MS
        if not (error_alarm or latency_alarm):
            continue
        severe = [
            span
            for span in sample
            if span["body"]["error"] or span["body"]["duration_ns"] >= policy.p95_ms * NS_PER_MS
        ]
        started = severe[0]["body"]["start"]
        related_traces = {x["trace"] for x in sample}
        impacted_services = {row["service"] for key in related_traces for row in traces[key]}
        deploys = [
            row
            for row in events
            if row["kind"] == "deploy"
            and row["service"] in impacted_services
            and started - 2 * width <= row["at"] <= sample[-1]["at"]
        ]
        metrics = [
            row
            for row in events
            if row["kind"] == "metric"
            and row["service"] in impacted_services
            and (
                bucket * width <= row["at"] < (bucket + 1) * width
                or row["body"].get("temporality") == 1
                and 0 < row["body"].get("start", 0) <= sample[-1]["at"]
                and row["at"] >= started
            )
            and row["body"]["attrs"].get("http.route", route) == route
        ]
        codes = defaultdict(list)
        timeline = {row["id"]: row for row in deploys + metrics}
        for key in related_traces:
            for row in traces[key]:
                timeline[row["id"]] = row
                if row["kind"] == "log" and row["name"] in RULES:
                    codes[row["name"]].append(row["id"])
        for row in deploys:
            if row["body"]["attrs"].get("deployment.status") == "failed":
                codes["deployment"].append(row["id"])
        hypotheses = [
            {
                "title": RULES[k][0],
                "runbook": RULES[k][1],
                "evidence": sorted(set(ids)),
                "classification": "UNVERIFIED HYPOTHESIS",
            }
            for k, ids in sorted(codes.items())
        ]
        incidents.append(
            {
                "id": digest([service, route, bucket, width])[:24],
                "service": service,
                "route": route,
                "bucket_at": bucket * width,
                "first_symptom": started,
                "observed": len(sample),
                "failed": len(failed),
                "p95_ms": round(p95 / NS_PER_MS, 3),
                "error_alarm": error_alarm,
                "latency_alarm": latency_alarm,
                "facts": [span["id"] for span in severe],
                "hypotheses": hypotheses,
                "correlations": [{"kind": "deployment", "evidence": row["id"]} for row in deploys],
                "timeline": sorted(timeline.values(), key=lambda row: (row["at"], row["id"])),
            }
        )
    return {
        "algorithm": "fixed-utc-window-v1",
        "incidents": incidents,
        "edges": [
            {"from": a, "to": b, "spans": counts} for (a, b), counts in sorted(edges.items())
        ],
    }
