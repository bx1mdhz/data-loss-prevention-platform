"""Flask web UI for the Data Loss Prevention Platform (port 3131)."""
import os

from flask import (Flask, Response, abort, redirect, render_template,
                   request, url_for)

import assets as assets_mod
import coverage
import incidents as incidents_mod
import policies as policies_mod
import reports
from db import (ACTIONS, ASSET_TYPES, CHANNELS, CLASSIFICATIONS, DEFAULT_DB,
                PATTERN_TYPES, SEVERITIES, connect, init_db, list_audit)
from demo_data import load_demo
from scanner import get_session, list_sessions, scan_text


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or os.environ.get("DLP_DB", DEFAULT_DB)
    init_db(app.config["DB_PATH"])

    def conn():
        return connect(app.config["DB_PATH"])

    @app.context_processor
    def inject():
        return {"classifications": CLASSIFICATIONS, "channels": CHANNELS,
                "pattern_types": PATTERN_TYPES, "actions": ACTIONS,
                "severities": SEVERITIES, "asset_types": ASSET_TYPES}

    @app.route("/")
    def dashboard():
        c = conn()
        try:
            data = coverage.dashboard(c)
            data["audit"] = list_audit(c, limit=8)
            return render_template("dashboard.html", d=data)
        finally:
            c.close()

    @app.route("/demo", methods=["POST"])
    def load_demo_route():
        c = conn()
        try:
            load_demo(c)
            return redirect(url_for("dashboard"))
        finally:
            c.close()

    # ---- assets ---------------------------------------------------------
    @app.route("/assets")
    def asset_list():
        c = conn()
        try:
            items = assets_mod.list_assets(
                c, search=request.args.get("q", ""),
                classification=request.args.get("classification", ""),
                status=request.args.get("status", ""))
            scores = {s["asset"]["id"]: s
                      for s in coverage.overall(c)["assets"]}
            return render_template("assets.html", assets=items, scores=scores,
                                   q=request.args.get("q", ""))
        finally:
            c.close()

    @app.route("/assets", methods=["POST"])
    def asset_create():
        c = conn()
        try:
            f = request.form
            asset = assets_mod.create_asset(
                c, f.get("name", ""), f.get("asset_type", "database"),
                f.get("classification", "internal"), f.get("owner", ""),
                f.get("department", ""), f.get("location", ""),
                int(f.get("record_count") or 0),
                bool(f.get("encryption_at_rest")),
                f.get("last_access_review", ""),
                int(f.get("retention_days") or 365),
                f.get("status", "active"), f.get("notes", ""))
            return redirect(url_for("asset_detail", asset_id=asset["id"]))
        except ValueError as exc:
            return render_template("assets.html", assets=assets_mod.list_assets(c),
                                   scores={}, q="", error=str(exc)), 400
        finally:
            c.close()

    @app.route("/assets/<int:asset_id>")
    def asset_detail(asset_id):
        c = conn()
        try:
            asset = assets_mod.get_asset(c, asset_id) or abort(404)
            return render_template(
                "asset_detail.html", asset=asset,
                score=coverage.asset_score(c, asset),
                incidents=[i for i in incidents_mod.list_incidents(c)
                           if i["asset_id"] == asset_id],
                tasks=incidents_mod.list_tasks(c, asset_id=asset_id),
                scans=[s for s in list_sessions(c) if s["asset_id"] == asset_id])
        finally:
            c.close()

    @app.route("/assets/<int:asset_id>/delete", methods=["POST"])
    def asset_delete(asset_id):
        c = conn()
        try:
            assets_mod.delete_asset(c, asset_id)
            return redirect(url_for("asset_list"))
        except ValueError:
            abort(404)
        finally:
            c.close()

    # ---- policies -------------------------------------------------------
    @app.route("/policies")
    def policy_list():
        c = conn()
        try:
            return render_template(
                "policies.html",
                policies=policies_mod.list_policies(c),
                coverage=coverage.policy_coverage(c))
        finally:
            c.close()

    @app.route("/policies", methods=["POST"])
    def policy_create():
        c = conn()
        try:
            f = request.form
            policy = policies_mod.create_policy(
                c, f.get("name", ""), f.get("pattern_type", "keyword"),
                f.get("keyword", ""), f.get("classification_min", "confidential"),
                f.get("severity", "medium"), f.get("action", "monitor"),
                int(f.get("threshold") or 1), bool(f.get("enabled")),
                f.getlist("channels"), f.get("description", ""))
            return redirect(url_for("policy_detail", policy_id=policy["id"]))
        except ValueError as exc:
            return render_template(
                "policies.html", policies=policies_mod.list_policies(c),
                coverage=coverage.policy_coverage(c), error=str(exc)), 400
        finally:
            c.close()

    @app.route("/policies/<int:policy_id>")
    def policy_detail(policy_id):
        c = conn()
        try:
            policy = policies_mod.get_policy(c, policy_id) or abort(404)
            return render_template(
                "policy_detail.html", policy=policy,
                incidents=[i for i in incidents_mod.list_incidents(c)
                           if i["policy_id"] == policy_id])
        finally:
            c.close()

    @app.route("/policies/<int:policy_id>/toggle", methods=["POST"])
    def policy_toggle(policy_id):
        c = conn()
        try:
            policy = policies_mod.get_policy(c, policy_id) or abort(404)
            policies_mod.update_policy(c, policy_id,
                                       enabled=not policy["enabled"])
            return redirect(url_for("policy_detail", policy_id=policy_id))
        finally:
            c.close()

    @app.route("/policies/<int:policy_id>/delete", methods=["POST"])
    def policy_delete(policy_id):
        c = conn()
        try:
            policies_mod.delete_policy(c, policy_id)
            return redirect(url_for("policy_list"))
        except ValueError:
            abort(404)
        finally:
            c.close()

    # ---- channels -------------------------------------------------------
    @app.route("/channels")
    def channel_list():
        c = conn()
        try:
            return render_template("channels.html",
                                   coverage=coverage.channel_coverage(c))
        finally:
            c.close()

    @app.route("/channels/<channel>", methods=["POST"])
    def channel_update(channel):
        c = conn()
        try:
            f = request.form
            policies_mod.update_channel_control(
                c, channel, monitoring_enabled=bool(f.get("monitoring_enabled")),
                block_restricted=bool(f.get("block_restricted")),
                warn_confidential=bool(f.get("warn_confidential")),
                owner=f.get("owner", ""), notes=f.get("notes", ""))
            return redirect(url_for("channel_list"))
        except ValueError:
            abort(404)
        finally:
            c.close()

    # ---- scan -----------------------------------------------------------
    @app.route("/scan", methods=["GET", "POST"])
    def scan():
        c = conn()
        try:
            result = None
            if request.method == "POST":
                f = request.form
                asset_id = int(f["asset_id"]) if f.get("asset_id") else None
                result = scan_text(
                    c, f.get("text", ""), channel=f.get("channel", "email"),
                    classification=f.get("classification", "internal"),
                    asset_id=asset_id, source_label=f.get("source_label", ""))
                if f.get("open_incident") and result["findings"]:
                    incidents_mod.incident_from_scan(c, result)
            return render_template("scan.html", result=result,
                                   assets=assets_mod.list_assets(c),
                                   sessions=list_sessions(c, limit=20))
        except ValueError as exc:
            return render_template("scan.html", result=None,
                                   assets=assets_mod.list_assets(c),
                                   sessions=list_sessions(c, limit=20),
                                   error=str(exc)), 400
        finally:
            c.close()

    @app.route("/scans/<int:session_id>")
    def scan_detail(session_id):
        c = conn()
        try:
            session = get_session(c, session_id) or abort(404)
            return render_template("scan_detail.html", session=session)
        finally:
            c.close()

    # ---- incidents ------------------------------------------------------
    @app.route("/incidents")
    def incident_list():
        c = conn()
        try:
            return render_template(
                "incidents.html",
                incidents=incidents_mod.list_incidents(
                    c, status=request.args.get("status", ""),
                    severity=request.args.get("severity", "")),
                overdue=incidents_mod.overdue_incidents(c))
        finally:
            c.close()

    @app.route("/incidents/<int:incident_id>")
    def incident_detail(incident_id):
        c = conn()
        try:
            incident = incidents_mod.get_incident(c, incident_id) or abort(404)
            return render_template("incident_detail.html", incident=incident)
        finally:
            c.close()

    @app.route("/incidents/<int:incident_id>/transition", methods=["POST"])
    def incident_transition(incident_id):
        c = conn()
        try:
            incidents_mod.transition_incident(
                c, incident_id, request.form.get("status", ""),
                resolution=request.form.get("resolution") or None,
                assignee=request.form.get("assignee") or None)
            return redirect(url_for("incident_detail",
                                    incident_id=incident_id))
        except ValueError as exc:
            incident = incidents_mod.get_incident(c, incident_id) or abort(404)
            return render_template("incident_detail.html", incident=incident,
                                   error=str(exc)), 400
        finally:
            c.close()

    # ---- exceptions & tasks ---------------------------------------------
    @app.route("/exceptions", methods=["GET", "POST"])
    def exception_list():
        c = conn()
        try:
            error = None
            if request.method == "POST":
                f = request.form
                try:
                    incidents_mod.create_exception(
                        c, f.get("label", ""), f.get("pattern_type", "email"),
                        f.get("value", ""), f.get("reason", ""),
                        f.get("approved_by", ""), f.get("expires_at", ""))
                    return redirect(url_for("exception_list"))
                except ValueError as exc:
                    error = str(exc)
            return render_template(
                "exceptions.html",
                exceptions=incidents_mod.list_exceptions(c), error=error), \
                (400 if error else 200)
        finally:
            c.close()

    @app.route("/exceptions/<int:exception_id>/delete", methods=["POST"])
    def exception_delete(exception_id):
        c = conn()
        try:
            incidents_mod.delete_exception(c, exception_id)
            return redirect(url_for("exception_list"))
        except ValueError:
            abort(404)
        finally:
            c.close()

    @app.route("/tasks", methods=["GET", "POST"])
    def task_list():
        c = conn()
        try:
            if request.method == "POST":
                f = request.form
                try:
                    incidents_mod.create_task(
                        c, f.get("title", ""),
                        incident_id=int(f["incident_id"]) if f.get("incident_id") else None,
                        asset_id=int(f["asset_id"]) if f.get("asset_id") else None,
                        assignee=f.get("assignee", ""),
                        priority=f.get("priority", "medium"),
                        due_date=f.get("due_date", ""), notes=f.get("notes", ""))
                except ValueError as exc:
                    return render_template(
                        "tasks.html", tasks=incidents_mod.list_tasks(c),
                        overdue=incidents_mod.overdue_tasks(c),
                        assets=assets_mod.list_assets(c),
                        error=str(exc)), 400
                return redirect(url_for("task_list"))
            return render_template(
                "tasks.html", tasks=incidents_mod.list_tasks(c),
                overdue=incidents_mod.overdue_tasks(c),
                assets=assets_mod.list_assets(c))
        finally:
            c.close()

    @app.route("/tasks/<int:task_id>/status", methods=["POST"])
    def task_status(task_id):
        c = conn()
        try:
            incidents_mod.update_task(c, task_id,
                                      status=request.form.get("status", "open"))
            return redirect(url_for("task_list"))
        except ValueError:
            abort(404)
        finally:
            c.close()

    # ---- reports & history ----------------------------------------------
    @app.route("/reports")
    def reports_page():
        c = conn()
        try:
            return render_template("reports.html", formats=reports.FORMATS,
                                   preview=reports.markdown_report(c))
        finally:
            c.close()

    @app.route("/reports/<fmt>")
    def report_download(fmt):
        c = conn()
        try:
            body = reports.render(c, fmt)
            ext = "md" if fmt == "markdown" else "csv"
            return Response(body, mimetype=reports.content_type(fmt), headers={
                "Content-Disposition":
                f"attachment; filename=dlp-report.{ext}"})
        except ValueError:
            abort(404)
        finally:
            c.close()

    @app.route("/history")
    def history():
        c = conn()
        try:
            return render_template("history.html", audit=list_audit(c))
        finally:
            c.close()

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", message="Not found."), 404

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3131, debug=False)
