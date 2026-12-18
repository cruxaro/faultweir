import os
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import asdict
from json import loads

from .analysis import RUNBOOKS, Policy, analyze
from .otlp import NS_PER_SEC, InputError, canonical, digest, timestamp

SCHEMA = """
CREATE TABLE observation (
 seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, service TEXT NOT NULL,
 at INTEGER NOT NULL, trace TEXT, name TEXT NOT NULL, body TEXT NOT NULL, received INTEGER NOT NULL
) STRICT;
CREATE INDEX observation_time ON observation(at,seq);
CREATE INDEX observation_trace ON observation(trace,at,seq);
CREATE TABLE scan (
 id TEXT PRIMARY KEY, start INTEGER NOT NULL, stop INTEGER NOT NULL,
 cutoff INTEGER NOT NULL, policy TEXT NOT NULL, document TEXT NOT NULL, captured INTEGER NOT NULL
) STRICT;
CREATE TABLE proposal (
 id TEXT PRIMARY KEY, scan TEXT NOT NULL REFERENCES scan(id), incident TEXT NOT NULL,
 runbook TEXT NOT NULL, notes TEXT NOT NULL, author TEXT NOT NULL, at INTEGER NOT NULL
) STRICT;
CREATE TABLE review (
 proposal TEXT PRIMARY KEY REFERENCES proposal(id), decision TEXT NOT NULL,
 reviewer TEXT NOT NULL, rationale TEXT NOT NULL, at INTEGER NOT NULL
) STRICT;
CREATE TABLE report (
 seq INTEGER PRIMARY KEY, scan TEXT NOT NULL REFERENCES scan(id), incident TEXT NOT NULL,
 impact TEXT NOT NULL, followup TEXT NOT NULL, author TEXT NOT NULL, at INTEGER NOT NULL
) STRICT;
PRAGMA user_version=1;
"""


def convert(row):
    value = dict(row)
    value["body"] = loads(value["body"])
    return value


class Store:
    def __init__(self, path):
        self.path = path.resolve()

    def initialize(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(self.path)) as cx:
            cx.execute("PRAGMA journal_mode=WAL")
            cx.executescript(SCHEMA)

    @contextmanager
    def connect(self, write=False):
        if not self.path.is_file() or self.path.stat().st_mode & 0o077:
            raise InputError("initialize a private database with mode 0600")
        with (
            closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=4)) as cx,
            cx,
        ):
            cx.row_factory = sqlite3.Row
            if cx.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise InputError("unknown workspace schema")
            cx.execute("PRAGMA foreign_keys=ON")
            cx.execute("PRAGMA synchronous=FULL")
            cx.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield cx

    def ingest(self, events):
        added = 0
        received = time.time_ns()
        with self.connect(write=True) as cx:
            for row in events:
                ref, kind, service, at, trace, name, body = (
                    row[key] for key in ("id", "kind", "service", "at", "trace", "name", "body")
                )
                body = canonical(body)
                result = cx.execute(
                    "INSERT INTO observation(id,kind,service,at,trace,name,body,received) "
                    "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                    (ref, kind, service, at, trace, name, body, received),
                )
                if result.rowcount:
                    added += 1
                else:
                    exists = cx.execute(
                        "SELECT kind,service,at,trace,name,body FROM observation WHERE id=?", (ref,)
                    ).fetchone()
                    if tuple(exists) != (kind, service, at, trace, name, body):
                        raise InputError("record identity already exists with different evidence")
        return {"added": added, "duplicate": len(events) - added}

    def capture(self, start, stop, policy, *, replay=None):
        with self.connect() as cx:
            if replay:
                item = lookup(cx, replay)
                start, stop, cutoff = item["start"], item["stop"], item["cutoff"]
                policy = Policy(**loads(item["policy"]))
            else:
                if start is None and stop is None:
                    bounds = cx.execute("SELECT min(at),max(at) FROM observation").fetchone()
                    if bounds[0] is None:
                        raise InputError("no telemetry has been received")
                    stop = bounds[1] + 1
                    start = max(bounds[0], stop - 7200 * NS_PER_SEC)
                cutoff = cx.execute("SELECT coalesce(max(seq),0) FROM observation").fetchone()[0]
            if timestamp(start) >= timestamp(stop) or stop - start > 7 * 24 * 3600 * NS_PER_SEC:
                raise InputError("select a nonempty time range of at most seven days")
            raw = [
                convert(row)
                for row in cx.execute(
                    "SELECT * FROM observation WHERE at>=? AND at<? AND seq<=? "
                    "ORDER BY at,id LIMIT 5001",
                    (start, stop, cutoff),
                )
            ]
        if len(raw) > 5000:
            raise InputError("shrink the time range to at most 5000 observations")
        doc = analyze(raw, policy)
        doc["observations"] = len(raw)
        ref = digest([start, stop, cutoff, asdict(policy), doc])[:28]
        if replay:
            return {
                "matches": ref == replay and canonical(doc) == item["document"],
                "scan": replay,
                "document": doc,
            }
        with self.connect(write=True) as cx:
            cx.execute(
                "INSERT OR IGNORE INTO scan VALUES (?,?,?,?,?,?,?)",
                (
                    ref,
                    start,
                    stop,
                    cutoff,
                    canonical(asdict(policy)),
                    canonical(doc),
                    time.time_ns(),
                ),
            )
        return {"scan": ref, "document": doc}

    def scans(self):
        with self.connect() as cx:
            return [
                dict(row) | {"document": loads(row["document"])}
                for row in cx.execute("SELECT * FROM scan ORDER BY captured DESC LIMIT 40")
            ]

    def scan(self, ref):
        with self.connect() as cx:
            row = dict(lookup(cx, ref))
        return row | {"document": loads(row["document"]), "policy": loads(row["policy"])}

    def trace(self, trace, ref):
        with self.connect() as cx:
            scan = lookup(cx, ref)
            return [
                convert(row)
                for row in cx.execute(
                    "SELECT * FROM observation WHERE trace=? AND seq<=? ORDER BY at,id LIMIT 750",
                    (trace, scan["cutoff"]),
                )
            ]

    def propose(self, ref, incident, runbook, notes, actor):
        if actor != "investigator":
            raise InputError("investigator role required")
        if len(notes.strip()) < 4 or len(notes) > 1000:
            raise InputError("explain the proposed action in four to 1000 characters")
        with self.connect(write=True) as cx:
            event = incident_for(cx, ref, incident)
            eligible = {"triage"} | {x["runbook"] for x in event["hypotheses"]}
            if runbook not in eligible:
                raise InputError("select an applicable runbook")
            now = time.time_ns()
            token = digest([ref, incident, runbook, notes, actor, now])[:28]
            cx.execute(
                "INSERT INTO proposal VALUES (?,?,?,?,?,?,?)",
                (token, ref, incident, runbook, notes.strip(), actor, now),
            )
        return token

    def decide(self, ref, incident, proposal, decision, rationale, actor):
        if actor != "reviewer":
            raise InputError("reviewer role required")
        if decision not in ("approve", "reject") or not 4 <= len(rationale.strip()) <= 1000:
            raise InputError("select a decision and provide four to 1000 characters of rationale")
        with self.connect(write=True) as cx:
            item = cx.execute(
                "SELECT * FROM proposal WHERE id=? AND scan=? AND incident=?",
                (proposal, ref, incident),
            ).fetchone()
            if item is None or item["author"] == actor:
                raise InputError("no eligible proposal")
            entry = cx.execute(
                "INSERT OR IGNORE INTO review VALUES (?,?,?,?,?)",
                (proposal, decision, actor, rationale.strip(), time.time_ns()),
            )
            if not entry.rowcount:
                raise InputError("this proposal already has a decision")

    def note(self, ref, incident, impact, followup, actor):
        if actor != "investigator" or any(
            not 4 <= len(text.strip()) <= 2000 for text in (impact, followup)
        ):
            raise InputError(
                "investigator role and substantive impact and follow-up notes are required"
            )
        with self.connect(write=True) as cx:
            incident_for(cx, ref, incident)
            cx.execute(
                "INSERT INTO report(scan,incident,impact,followup,author,at) VALUES (?,?,?,?,?,?)",
                (ref, incident, impact.strip(), followup.strip(), actor, time.time_ns()),
            )

    def findings(self, ref, incident):
        with self.connect() as cx:
            details = incident_for(cx, ref, incident)
            proposals = [
                dict(row)
                for row in cx.execute(
                    "SELECT p.*,r.decision,r.rationale,r.reviewer FROM proposal p "
                    "LEFT JOIN review r ON p.id=r.proposal WHERE p.scan=? AND p.incident=? ORDER BY p.at",
                    (ref, incident),
                )
            ]
            notes = [
                dict(row)
                for row in cx.execute(
                    "SELECT * FROM report WHERE scan=? AND incident=? ORDER BY seq", (ref, incident)
                )
            ]
        runbooks = {
            key: RUNBOOKS[key] for key in {"triage", *(h["runbook"] for h in details["hypotheses"])}
        }
        return {"evidence": details, "proposals": proposals, "notes": notes, "runbooks": runbooks}


def lookup(cx, ref):
    row = cx.execute("SELECT * FROM scan WHERE id=?", (ref,)).fetchone()
    if row is None:
        raise InputError("scan does not exist")
    return row


def incident_for(cx, ref, incident):
    doc = loads(lookup(cx, ref)["document"])
    for item in doc["incidents"]:
        if item["id"] == incident:
            return item
    raise InputError("incident does not exist in this scan")
