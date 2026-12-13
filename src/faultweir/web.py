import hmac
import re
import secrets
import sqlite3
from datetime import UTC, datetime

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from .analysis import Policy
from .otlp import MAX_BODY, InputError, canonical, parse


def app_for(store, credentials, key):
    if len(set(credentials.values())) != 3:
        raise InputError("use three independent workspace credentials")
    if key in credentials.values():
        raise InputError("session key must differ from every workspace credential")
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=key,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_HTTPONLY=True,
        TRUSTED_HOSTS=["127.0.0.1"],
        MAX_CONTENT_LENGTH=MAX_BODY,
        MAX_FORM_MEMORY_SIZE=16000,
    )

    @app.template_filter("clock")
    def clock(ns):
        secs, nanos = divmod(ns, 1_000_000_000)
        time = datetime.fromtimestamp(secs, UTC)
        return time.strftime("%Y-%m-%d %H:%M:%S") + f".{nanos // 1_000_000:03d}Z"

    @app.before_request
    def prepare():
        if request.routing_exception:
            raise request.routing_exception
        if request.endpoint in ("collect", "static"):
            return None
        g.role = session.get("role")
        if request.method == "POST":
            token = session.get("csrf")
            if not token or not hmac.compare_digest(
                token.encode(), request.form.get("csrf", "").encode()
            ):
                abort(403)
        if not g.role and request.endpoint != "login":
            return redirect(url_for("login"))
        return None

    @app.context_processor
    def vars_():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return {"csrf": session["csrf"]}

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(InputError)
    def invalid(error):
        return render_template("message.html", message=str(error)), 422

    @app.post("/v1/<signal>")
    def collect(signal):
        token = request.headers.get("Authorization", "").encode()
        expected = ("Bearer " + credentials["collector"]).encode()
        if not hmac.compare_digest(token, expected):
            return Response(
                "collector authentication required\n", status=401, mimetype="text/plain"
            )
        if request.mimetype != "application/x-protobuf":
            return Response("use binary OTLP protobuf\n", status=415, mimetype="text/plain")
        try:
            store.ingest(
                parse(signal, request.get_data(), request.headers.get("Content-Encoding", ""))
            )
        except InputError as exc:
            return Response(str(exc) + "\n", status=400, mimetype="text/plain")
        except sqlite3.OperationalError:
            return Response(
                "collector storage temporarily unavailable\n", status=503, mimetype="text/plain"
            )
        return Response(b"", mimetype="application/x-protobuf")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            role = request.form.get("role")
            present = request.form.get("token", "").encode()
            if role not in ("investigator", "reviewer") or not hmac.compare_digest(
                present, credentials[role].encode()
            ):
                return render_template("login.html", error=True), 401
            session.clear()
            session["role"] = role
            return redirect(url_for("index"), 303)
        return render_template("login.html", error=False)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"), 303)

    @app.get("/")
    def index():
        return render_template("index.html", scans=store.scans())

    @app.post("/capture")
    def capture():
        if g.role != "investigator":
            abort(403)
        result = store.capture(None, None, Policy())
        return redirect(url_for("scan", ref=result["scan"]), 303)

    @app.get("/scans/<ref>")
    def scan(ref):
        return render_template("scan.html", item=store.scan(ref))

    @app.post("/scans/<ref>/replay")
    def replay(ref):
        result = store.capture(None, None, None, replay=ref)
        flash(
            "Replay matched the captured evidence."
            if result["matches"]
            else "Replay differed from the capture."
        )
        return redirect(url_for("scan", ref=ref), 303)

    @app.get("/scans/<ref>/traces/<trace>")
    def trace_view(ref, trace):
        if not re.fullmatch("[a-f0-9]{32}", trace):
            abort(404)
        return render_template("trace.html", ref=ref, trace=trace, rows=store.trace(trace, ref))

    @app.get("/scans/<ref>/incidents/<incident>")
    def incident_view(ref, incident):
        return render_template("incident.html", ref=ref, data=store.findings(ref, incident))

    @app.post("/scans/<ref>/incidents/<incident>/proposal")
    def proposal(ref, incident):
        if g.role != "investigator":
            abort(403)
        store.propose(ref, incident, request.form["runbook"], request.form["notes"], g.role)
        flash("Advisory proposal recorded.")
        return redirect(url_for("incident_view", ref=ref, incident=incident), 303)

    @app.post("/scans/<ref>/incidents/<incident>/review")
    def decision(ref, incident):
        if g.role != "reviewer":
            abort(403)
        store.decide(
            ref,
            incident,
            request.form["proposal"],
            request.form["decision"],
            request.form["rationale"],
            g.role,
        )
        flash("Decision recorded.")
        return redirect(url_for("incident_view", ref=ref, incident=incident), 303)

    @app.post("/scans/<ref>/incidents/<incident>/report")
    def report(ref, incident):
        if g.role != "investigator":
            abort(403)
        store.note(ref, incident, request.form["impact"], request.form["followup"], g.role)
        flash("Post-incident notes added.")
        return redirect(url_for("incident_view", ref=ref, incident=incident), 303)

    @app.get("/scans/<ref>/incidents/<incident>/export")
    def export(ref, incident):
        item = store.findings(ref, incident)
        item["scan"] = ref
        return Response(
            canonical(item) + "\n",
            mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="incident-report.json"'},
        )

    return app
