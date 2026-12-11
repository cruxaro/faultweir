import gzip
import hashlib
import io
import json
import math
import re

from google.protobuf.message import DecodeError
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

MAX_BODY = 1_048_576
MAX_EVENTS = 2048
PROTOCOL = {
    "traces": ExportTraceServiceRequest,
    "logs": ExportLogsServiceRequest,
    "metrics": ExportMetricsServiceRequest,
}
ATTRIBUTES = {
    "http.route",
    "http.response.status_code",
    "error.type",
    "event.code",
    "deployment.status",
    "deployment.version",
    "deployment.environment.name",
    "server.address",
    "db.system.name",
    "service.version",
    "service.instance.id",
    "region",
    "outcome",
}
NAME = re.compile(r"[a-zA-Z0-9_./-]{1,100}")
NS_PER_MS = 1_000_000
NS_PER_SEC = 1_000_000_000
UPPER_TIME = 9_000_000_000_000_000_000


class InputError(ValueError):
    pass


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def digest(data):
    return hashlib.sha256(canonical(data).encode()).hexdigest()


def label(value):
    if isinstance(value, str) and NAME.fullmatch(value):
        return value
    return "unknown"


def attributes(items, allowed=ATTRIBUTES):
    result = {}
    for item in items:
        kind = item.value.WhichOneof("value")
        if item.key not in allowed:
            continue
        if kind == "string_value":
            result[item.key] = item.value.string_value[:180]
        elif kind in ("bool_value", "int_value"):
            result[item.key] = getattr(item.value, kind)
        elif kind == "double_value" and math.isfinite(item.value.double_value):
            result[item.key] = item.value.double_value
    return result


def timestamp(value):
    if type(value) is not int or not 0 < value <= UPPER_TIME:
        raise InputError("record timestamp is missing or out of range")
    return value


def trace_id(value, size):
    if not value:
        return None
    if len(value) != size or not any(value):
        raise InputError("invalid OTLP trace or span identifier")
    return value.hex()


def spans(req):
    for resource in req.resource_spans:
        context = attributes(
            resource.resource.attributes, {"service.name", "service.version", "service.instance.id"}
        )
        service = label(context.get("service.name"))
        for scope in resource.scope_spans:
            for item in scope.spans:
                trace = trace_id(item.trace_id, 16)
                span = trace_id(item.span_id, 8)
                start, end = (
                    timestamp(item.start_time_unix_nano),
                    timestamp(item.end_time_unix_nano),
                )
                if not trace or not span or end < start:
                    raise InputError("span must have a trace, an ID and a valid duration")
                values = attributes(item.attributes)
                code = values.get("http.response.status_code", 0)
                yield {
                    "id": digest(["span", trace, span]),
                    "kind": "span",
                    "service": service,
                    "at": end,
                    "trace": trace,
                    "name": item.name[:160],
                    "body": {
                        "span": span,
                        "parent": trace_id(item.parent_span_id, 8),
                        "start": start,
                        "duration_ns": end - start,
                        "span_kind": item.kind,
                        "error": item.status.code == 2 or type(code) is int and code >= 500,
                        "attrs": context | values,
                    },
                }


def logs(req):
    for resource in req.resource_logs:
        context = attributes(
            resource.resource.attributes, {"service.name", "service.version", "service.instance.id"}
        )
        service = label(context.get("service.name"))
        for scope in resource.scope_logs:
            for item in scope.log_records:
                at = timestamp(item.time_unix_nano or item.observed_time_unix_nano)
                trace = trace_id(item.trace_id, 16)
                attrs = attributes(item.attributes)
                text = (
                    item.body.string_value[:500]
                    if item.body.WhichOneof("value") == "string_value"
                    else ""
                )
                code = label(attrs.get("event.code"))
                kind = "deploy" if code == "deployment" else "log"
                body = {
                    "message": text,
                    "severity": item.severity_number,
                    "span": trace_id(item.span_id, 8),
                    "attrs": context | attrs,
                }
                yield {
                    "id": digest([kind, service, at, trace, code, body]),
                    "kind": kind,
                    "service": service,
                    "at": at,
                    "trace": trace,
                    "name": code,
                    "body": body,
                }


def metrics(req):
    for resource in req.resource_metrics:
        context = attributes(
            resource.resource.attributes, {"service.name", "service.version", "service.instance.id"}
        )
        service = label(context.get("service.name"))
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                variant = metric.WhichOneof("data")
                if variant not in ("gauge", "sum", "histogram"):
                    raise InputError(
                        "supported OTLP metric types are gauge, sum and explicit histogram"
                    )
                stream = getattr(metric, variant)
                for pt in stream.data_points:
                    at = timestamp(pt.time_unix_nano)
                    identity = context | attributes(pt.attributes)
                    attrs = {
                        "attrs": identity,
                        "type": variant,
                        "unit": metric.unit[:24],
                        "start": pt.start_time_unix_nano,
                        "scope": scope.scope.name[:80],
                    }
                    if variant == "histogram":
                        if (
                            len(pt.explicit_bounds) > 48
                            or len(pt.bucket_counts) != len(pt.explicit_bounds) + 1
                            or sum(pt.bucket_counts) != pt.count
                            or any(not math.isfinite(x) for x in pt.explicit_bounds)
                            or any(
                                a >= b
                                for a, b in zip(
                                    pt.explicit_bounds, pt.explicit_bounds[1:], strict=False
                                )
                            )
                            or pt.HasField("sum")
                            and not math.isfinite(pt.sum)
                        ):
                            raise InputError("invalid histogram bounds or bucket counts")
                        value = {
                            "count": pt.count,
                            "sum": pt.sum if pt.HasField("sum") else None,
                            "bounds": list(pt.explicit_bounds),
                            "buckets": list(pt.bucket_counts),
                            "temporality": stream.aggregation_temporality,
                        }
                    else:
                        column = pt.WhichOneof("value")
                        val = getattr(pt, column) if column else None
                        if val is None or not math.isfinite(val):
                            raise InputError("metric must carry a finite numerical value")
                        value = {"value": val}
                        if variant == "sum":
                            value |= {
                                "temporality": stream.aggregation_temporality,
                                "monotonic": stream.is_monotonic,
                            }
                    name = metric.name[:160]
                    ref = digest(["metric", service, name, at, attrs])
                    yield {
                        "id": ref,
                        "kind": "metric",
                        "service": service,
                        "at": at,
                        "trace": None,
                        "name": name,
                        "body": attrs | value,
                    }


def parse(signal, wire, encoding="identity"):
    if signal not in PROTOCOL or len(wire) > MAX_BODY:
        raise InputError("unsupported signal or request too large")
    if encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(wire)) as handle:
                wire = handle.read(MAX_BODY + 1)
        except (OSError, EOFError) as exc:
            raise InputError("invalid gzip body") from exc
        if len(wire) > MAX_BODY:
            raise InputError("uncompressed OTLP body too large")
    elif encoding not in ("", "identity"):
        raise InputError("unsupported content encoding")
    message = PROTOCOL[signal]()
    try:
        message.ParseFromString(wire)
    except DecodeError as exc:
        raise InputError("invalid OTLP protobuf body") from exc
    iterator = {"traces": spans, "logs": logs, "metrics": metrics}[signal](message)
    data = []
    for event in iterator:
        if len(data) >= MAX_EVENTS:
            raise InputError("too many observations in one payload")
        data.append(event)
    return data
