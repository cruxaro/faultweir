import gzip
import json
import os
import subprocess
import sys
import threading
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from faultweir.analysis import Policy, analyze
from faultweir.otlp import NS_PER_SEC, InputError, parse
from faultweir.store import Store
from faultweir.web import app_for
from scripts.lab import lab, string


@pytest.fixture
def workspace(tmp_path):
    store = Store(tmp_path / "events.sqlite")
    store.initialize()
    return store


def request():
    doc = ExportTraceServiceRequest()
    res = doc.resource_spans.add()
    string(res.resource.attributes, "service.name", "api")
    span = res.scope_spans.add().spans.add(
        trace_id=b"T" * 16,
        span_id=b"S" * 8,
        name="/api",
        kind=2,
        start_time_unix_nano=1_800_000_000 * NS_PER_SEC,
        end_time_unix_nano=1_800_000_000 * NS_PER_SEC + 100_000_000,
    )
    string(span.attributes, "http.route", "/api")
    return doc


def test_otlp_roundtrip_retry_and_conflict(workspace):
    doc = request()
    events = parse("traces", gzip.compress(doc.SerializeToString()), "gzip")
    assert workspace.ingest(events)["added"] == 1
    assert workspace.ingest(events)["duplicate"] == 1
    with pytest.raises(InputError, match="identity"):
        workspace.ingest([events[0] | {"id": "uncommitted"}, events[0] | {"name": "changed"}])
    with workspace.connect() as cx:
        assert cx.execute("SELECT count(*) FROM observation").fetchone()[0] == 1
    assert events[0]["trace"] == (b"T" * 16).hex()
    assert events[0]["body"]["duration_ns"] == 100_000_000


def test_malformed_and_decompression_limits():
    with pytest.raises(InputError, match="invalid OTLP"):
        parse("traces", b"\xff")
    with pytest.raises(InputError, match="too large"):
        parse("traces", gzip.compress(b"a" * 1_048_577), "gzip")
    with pytest.raises(InputError, match="content encoding"):
        parse("traces", b"", "other")


def test_event_time_replay_cutoff_and_independent_threshold(workspace):
    base = parse("traces", request().SerializeToString())[0]
    body = base["body"]
    start = base["at"] - NS_PER_SEC
    end = base["at"] + NS_PER_SEC
    events = []
    for index in range(20):
        error = index < 5
        ns = 100_000_000 if index > 17 else 20_000_000
        events.append(
            base
            | {
                "id": f"item{index}",
                "trace": str(index),
                "body": body | {"duration_ns": ns, "error": error},
            }
        )
    for count in range(2, 21):
        sample = events[:count]
        failed = sum(int(row["body"]["error"]) for row in sample)
        for percent in (25, 60, 100):
            policy = Policy(min_samples=2, error_percent=percent, p95_ms=1000)
            assert bool(analyze(sample, policy)["incidents"]) is (failed / count >= percent / 100)
    workspace.ingest(events[:10])
    scan = workspace.capture(start, end, Policy())
    workspace.ingest(events[10:])
    replay = workspace.capture(None, None, None, replay=scan["scan"])
    assert replay["matches"] and replay["document"]["observations"] == 10
    assert workspace.capture(start, end, Policy())["document"]["observations"] == 20


def test_durable_interrupted_write(workspace):
    code = """
import os
from pathlib import Path
import sys
from faultweir.store import Store
with Store(Path(sys.argv[1])).connect(write=True) as cx:
    cx.execute("INSERT INTO scan VALUES ('bad',1,2,0,'{}','{}',1)")
    os._exit(75)
"""
    proc = subprocess.run([sys.executable, "-c", code, str(workspace.path)], check=False)
    assert proc.returncode == 75
    assert workspace.scans() == []


def test_native_service_failures_and_review(workspace):
    class Quiet(WSGIRequestHandler):
        def log_message(self, *_args):
            pass

    credentials = {role: os.urandom(24).hex() for role in ("investigator", "reviewer", "collector")}
    app = app_for(workspace, credentials, os.urandom(32))
    with make_server("127.0.0.1", 0, app, handler_class=Quiet) as service:
        task = threading.Thread(target=service.serve_forever, daemon=True)
        task.start()
        try:
            result = lab(service.server_port, credentials["collector"], workspace)
        finally:
            service.shutdown()
            task.join(timeout=2)
    incident = next(row for row in result["document"]["incidents"] if row["route"] == "/reserve")
    scan, case = result["scan"], incident["id"]
    assert any(row["kind"] == "metric" for row in incident["timeline"])
    auth = app.test_client()
    host = {"base_url": "http://127.0.0.1"}
    response = auth.post("/v1/traces", data=b"", content_type="application/x-protobuf", **host)
    assert response.status_code == 401
    proposal = workspace.propose(
        scan, case, "db-contention", "Inspect lock holder.", "investigator"
    )
    with pytest.raises(InputError, match="reviewer"):
        workspace.decide(scan, case, proposal, "approve", "Reviewed evidence.", "investigator")
    workspace.decide(scan, case, proposal, "approve", "Reviewed evidence.", "reviewer")
    with pytest.raises(InputError, match="already"):
        workspace.decide(scan, case, proposal, "reject", "Revised decision.", "reviewer")
    workspace.note(
        scan, case, "Reservation requests returned errors", "Review writer latency", "investigator"
    )
    report = workspace.findings(scan, case)
    assert report["proposals"][0]["decision"] == "approve"
    assert report["notes"][0]["followup"] == "Review writer latency"
    assert json.dumps(report)


def test_session_key_must_be_separate_from_role_credentials(workspace):
    credentials = {"collector": "C" * 32, "investigator": "I" * 32, "reviewer": "R" * 32}
    with pytest.raises(InputError, match="session key must differ"):
        app_for(workspace, credentials, credentials["collector"])


def test_replay_detects_a_changed_boundary_with_the_same_observations(workspace):
    item = parse("traces", request().SerializeToString())[0]
    workspace.ingest([item])
    start = item["at"] - NS_PER_SEC
    scan = workspace.capture(start, item["at"] + NS_PER_SEC, Policy())
    ref = scan["scan"]
    assert workspace.capture(None, None, None, replay=ref)["matches"]
    with workspace.connect(write=True) as cx:
        cx.execute("UPDATE scan SET start=start+1 WHERE id=?", (ref,))
    replay = workspace.capture(None, None, None, replay=ref)
    assert replay["document"] == scan["document"]
    assert not replay["matches"]
