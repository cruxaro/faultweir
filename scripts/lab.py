"""Bounded localhost workload for verifying data collection and investigation quality."""

import argparse
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.trace import SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from faultweir.analysis import Policy
from faultweir.store import Store

LABELS = {
    "/reserve": "db-contention",
    "/quote": "dependency-outage",
    "/summary": "latency",
    "/dispatch": "failed-deployment",
    "/search": "partial-degradation",
}


def post(port, token, endpoint, message):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request(
            "POST",
            endpoint,
            message.SerializeToString(),
            {"Content-Type": "application/x-protobuf", "Authorization": "Bearer " + token},
        )
        response = client.getresponse()
        response.read()
        if response.status != 200:
            raise ValueError(f"collector returned HTTP {response.status}")
    finally:
        client.close()


def string(container, key, value):
    attr = container.add()
    attr.key = key
    attr.value.string_value = value


@contextmanager
def local_service(callback):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            pass

        def do_GET(self):
            status = callback(urlsplit(self.path).path, self.headers)
            self.send_response(status)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.03}, daemon=True
    )
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def get(port, route, headers=None):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request("GET", route, headers=headers or {})
        response = client.getresponse()
        response.read()
        return response.status
    finally:
        client.close()


def tracer(port, token, service):
    provider = TracerProvider(resource=Resource.create({"service.name": service}))
    provider.add_span_processor(
        SimpleSpanProcessor(
            OTLPSpanExporter(
                endpoint=f"http://127.0.0.1:{port}/v1/traces",
                headers={"Authorization": "Bearer " + token},
                timeout=4,
            )
        )
    )
    return provider, provider.get_tracer("faultweir.lab")


def lab(port, token, store):
    started = time.time_ns()
    trigger = {}
    log_bundle = ExportLogsServiceRequest()
    logs = log_bundle.resource_logs.add()
    string(logs.resource.attributes, "service.name", "fulfillment")
    entries = logs.scope_logs.add().log_records
    metric_bundle = ExportMetricsServiceRequest()
    metrics = metric_bundle.resource_metrics.add()
    string(metrics.resource.attributes, "service.name", "fulfillment")
    histogram_scope = metrics.scope_metrics.add()
    durations = {}
    gateway_provider, gateway = tracer(port, token, "fulfillment")
    dependency_provider, dependency = tracer(port, token, "pricing")
    propagate = TraceContextTextMapPropagator()

    def log(code, words, span=None, attributes=None):
        item = entries.add(time_unix_nano=time.time_ns(), severity_number=17)
        item.body.string_value = words
        string(item.attributes, "event.code", code)
        if span:
            identity = span.get_span_context()
            item.trace_id = identity.trace_id.to_bytes(16, "big")
            item.span_id = identity.span_id.to_bytes(8, "big")
        for key, value in (attributes or {}).items():
            string(item.attributes, key, value)

    versions = {"active": "release-a"}

    def downstream(_route, headers):
        context = propagate.extract(dict(headers.items()), getter=HeaderGetter(headers))
        with dependency.start_as_current_span("pricing lookup", context=context) as span:
            span.set_status(Status(StatusCode.ERROR))
            span.set_attribute("error.type", "dependency.unavailable")
            return 503

    with (
        tempfile.TemporaryDirectory(prefix="faultweir-lab-") as scratch,
        local_service(downstream) as downstream_port,
    ):
        database = Path(scratch) / "orders.sqlite"
        with sqlite3.connect(database) as conn:
            conn.execute("CREATE TABLE hold(item TEXT)")

        def request_handler(route, headers):
            before = time.perf_counter_ns()
            attrs = {
                "http.route": route,
                "service.version": versions["active"],
                "region": headers.get("X-Lab-Region", "west"),
            }
            with gateway.start_as_current_span(
                route, kind=SpanKind.SERVER, attributes=attrs
            ) as primary:
                code = 200
                if route == "/reserve":
                    with gateway.start_as_current_span("insert reservation") as child:
                        try:
                            with sqlite3.connect(database, timeout=0.003) as conn:
                                conn.execute("INSERT INTO hold VALUES ('reserve')")
                        except sqlite3.OperationalError as exc:
                            assert exc.sqlite_errorcode == sqlite3.SQLITE_BUSY
                            child.set_status(Status(StatusCode.ERROR))
                            log("db.busy", "SQLite reported writer contention", child)
                            code = 503
                elif route == "/quote":
                    bridge = {}
                    propagate.inject(bridge)
                    code = get(downstream_port, "/pricing", bridge)
                    log(
                        "dependency.unavailable",
                        "Pricing returned an unavailable response",
                        primary,
                    )
                elif route == "/summary":
                    time.sleep(0.095)
                    log("handler.slow", "Summary work exceeded the latency budget", primary)
                elif route == "/dispatch" and versions["active"] == "release-b":
                    code = 500
                    log(
                        "dispatch.invalid",
                        "Handler could not initialize selected configuration",
                        primary,
                    )
                elif route == "/search" and attrs["region"] == "east":
                    code = 503
                    log(
                        "region.degraded",
                        "A shard was unavailable in the east region",
                        primary,
                        {"region": attrs["region"]},
                    )
                primary.set_attribute("http.response.status_code", code)
                if code >= 500:
                    primary.set_status(Status(StatusCode.ERROR))
            durations.setdefault(route, []).append((time.perf_counter_ns() - before) / 1_000_000)
            return code

        with local_service(request_handler) as app_port, sqlite3.connect(database) as writer:
            writer.execute("BEGIN IMMEDIATE")
            for route in LABELS:
                trigger[route] = time.time_ns()
                if route == "/dispatch":
                    versions["active"] = "release-b"
                    log(
                        "deployment",
                        "Runtime switched to a revision that failed readiness",
                        attributes={
                            "deployment.status": "failed",
                            "deployment.version": "release-b",
                        },
                    )
                for ix in range(8):
                    get(app_port, route, {"X-Lab-Region": "east" if ix % 2 == 0 else "west"})
                if route == "/reserve":
                    writer.rollback()
            for _ in range(8):
                assert get(app_port, "/healthy") == 200
    gateway_provider.shutdown()
    dependency_provider.shutdown()

    post(port, token, "/v1/logs", log_bundle)
    at = time.time_ns()
    for route, values in durations.items():
        metric = histogram_scope.metrics.add(name="http.server.duration", unit="ms")
        metric.histogram.aggregation_temporality = 1
        point = metric.histogram.data_points.add(
            time_unix_nano=at,
            start_time_unix_nano=started,
            count=len(values),
            sum=sum(values),
            explicit_bounds=[25, 85],
        )
        point.bucket_counts.extend(
            [
                sum(v <= 25 for v in values),
                sum(25 < v <= 85 for v in values),
                sum(v > 85 for v in values),
            ]
        )
        string(point.attributes, "http.route", route)
    post(port, token, "/v1/metrics", metric_bundle)
    result = store.capture(started, time.time_ns() + 1, Policy())
    found = result["document"]["incidents"]
    relevant = {item["route"]: set(h["runbook"] for h in item["hypotheses"]) for item in found}
    measurements = {
        "observations": result["document"]["observations"],
        "incident_windows": len(found),
        "correct_route_detections": len(set(relevant) & set(LABELS)),
        "expected_routes": len(LABELS),
        "healthy_false_alarms": int("/healthy" in relevant),
        "supported_expected_hypotheses": sum(
            value in relevant.get(route, set()) for route, value in LABELS.items()
        ),
        "pipeline_ms": {
            route: round((time.time_ns() - ts) / 1_000_000, 3) for route, ts in trigger.items()
        },
    }
    assert measurements["correct_route_detections"] == len(LABELS), measurements
    assert measurements["supported_expected_hypotheses"] == len(LABELS), measurements
    assert not measurements["healthy_false_alarms"], measurements
    assert {"from": "fulfillment", "to": "pricing", "spans": 8} in result["document"]["edges"]
    assert store.capture(None, None, None, replay=result["scan"])["matches"] is True
    return result | {"measurements": measurements}


class HeaderGetter:
    def __init__(self, headers):
        self.headers = headers

    def get(self, _carrier, key):
        return self.headers.get_all(key)

    def keys(self, _carrier):
        return list(self.headers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = lab(args.port, os.environ["FAULTWEIR_COLLECTOR_TOKEN"], Store(args.db))
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"scan": result["scan"], "measurements": result["measurements"]}))


if __name__ == "__main__":
    main()
