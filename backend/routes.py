"""
Core application routes: dashboard, scan management, history, details,
reports, settings, and a small JSON API used by the dashboard charts.
"""

import os
from datetime import datetime, timezone

from flask import (
    Blueprint, render_template, redirect, url_for, flash, request,
    jsonify, send_file, current_app, abort
)
from flask_login import login_required, current_user

from backend.extensions import db, limiter
from backend.models import Scan, ScanResult, Vulnerability, Report
from backend.validators import (
    validate_target, validate_profile, VALID_PROFILES, ValidationError,
    is_authorized_target
)
from backend.scanner import run_scan, ScanAuthorizationError, ScanExecutionError
from backend.parser import parse_nmap_xml
from backend.risk_engine import score_port, score_script_output, highest_risk
from backend.cve_lookup import extract_cve_ids, lookup_cve
from backend.report import generate_all_reports
from backend.logger import log_event

routes_bp = Blueprint("routes", __name__)


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------

@routes_bp.route("/")
@login_required
def dashboard():
    user_scans = Scan.query.filter_by(user_id=current_user.id)

    total_scans = user_scans.count()
    recent_scans = user_scans.order_by(Scan.started_at.desc()).limit(5).all()

    result_ids = [r.id for r in ScanResult.query.join(Scan).filter(
        Scan.user_id == current_user.id).all()]

    open_ports = ScanResult.query.join(Scan).filter(
        Scan.user_id == current_user.id, ScanResult.state == "open").count()
    closed_ports = ScanResult.query.join(Scan).filter(
        Scan.user_id == current_user.id, ScanResult.state == "closed").count()
    filtered_ports = ScanResult.query.join(Scan).filter(
        Scan.user_id == current_user.id, ScanResult.state == "filtered").count()

    risk_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    if result_ids:
        vulns = Vulnerability.query.filter(Vulnerability.scan_result_id.in_(result_ids)).all()
        for v in vulns:
            risk_counts[v.risk_level] = risk_counts.get(v.risk_level, 0) + 1

    return render_template(
        "dashboard.html",
        total_scans=total_scans,
        recent_scans=recent_scans,
        open_ports=open_ports,
        closed_ports=closed_ports,
        filtered_ports=filtered_ports,
        risk_counts=risk_counts,
        profiles=VALID_PROFILES,
    )


@routes_bp.route("/api/dashboard-stats")
@login_required
def api_dashboard_stats():
    """JSON endpoint powering the Chart.js risk-distribution chart."""
    result_ids = [r.id for r in ScanResult.query.join(Scan).filter(
        Scan.user_id == current_user.id).all()]

    risk_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    if result_ids:
        vulns = Vulnerability.query.filter(Vulnerability.scan_result_id.in_(result_ids)).all()
        for v in vulns:
            risk_counts[v.risk_level] = risk_counts.get(v.risk_level, 0) + 1

    port_states = {"open": 0, "closed": 0, "filtered": 0}
    for state in port_states:
        port_states[state] = ScanResult.query.join(Scan).filter(
            Scan.user_id == current_user.id, ScanResult.state == state).count()

    return jsonify({"risk_counts": risk_counts, "port_states": port_states})


# --------------------------------------------------------------------------
# New Scan
# --------------------------------------------------------------------------

@routes_bp.route("/scans/new", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per hour")
def new_scan():
    if request.method == "POST":
        try:
            target = validate_target(request.form.get("target", ""))
            profile = validate_profile(request.form.get("profile", ""))
        except ValidationError as e:
            flash(str(e), "danger")
            return render_template("scans/new_scan.html", profiles=VALID_PROFILES)

        whitelist_path = current_app.config["AUTHORIZED_TARGETS_FILE"]
        if not is_authorized_target(target, whitelist_path):
            flash(
                f"'{target}' is not on the authorized-targets whitelist. "
                f"Only scan systems you own or are explicitly authorized to test. "
                f"Add the target to scripts/authorized_targets.txt first.",
                "danger",
            )
            return render_template("scans/new_scan.html", profiles=VALID_PROFILES)

        scan = Scan(
            user_id=current_user.id,
            target=target,
            profile=profile,
            nmap_command="pending",
            status="running",
        )
        db.session.add(scan)
        db.session.commit()

        log_event("SCAN_STARTED", details=f"target={target} profile={profile}",
                   user_id=current_user.id, ip_address=request.remote_addr)

        try:
            scan_meta = run_scan(target, profile, current_app.config)
            scan.nmap_command = scan_meta["command"]
            scan.raw_xml_path = scan_meta["xml_path"]

            parsed = parse_nmap_xml(scan_meta["xml_path"])
            _store_parsed_results(scan, parsed)

            scan.status = "completed"
            scan.completed_at = datetime.now(timezone.utc)
            db.session.commit()

            log_event("SCAN_COMPLETED", details=f"scan_id={scan.id}",
                       user_id=current_user.id, ip_address=request.remote_addr)

            flash(f"Scan #{scan.id} completed successfully.", "success")
            return redirect(url_for("routes.scan_details", scan_id=scan.id))

        except (ScanAuthorizationError, ScanExecutionError) as e:
            scan.status = "failed"
            scan.error_message = str(e)
            scan.completed_at = datetime.now(timezone.utc)
            db.session.commit()

            log_event("SCAN_FAILED", details=str(e), user_id=current_user.id,
                       ip_address=request.remote_addr)

            flash(f"Scan failed: {e}", "danger")
            return redirect(url_for("routes.scan_history"))

    return render_template("scans/new_scan.html", profiles=VALID_PROFILES)


def _store_parsed_results(scan: Scan, parsed: dict) -> None:
    """Persist parsed Nmap XML data as ScanResult / Vulnerability rows,
    running each finding through the risk engine and CVE enrichment."""

    all_risk_levels = []
    nvd_url = current_app.config["NVD_API_BASE_URL"]
    nvd_key = current_app.config["NVD_API_KEY"]

    for host in parsed["hosts"]:
        if host["os"]:
            scan.os_name = host["os"]["name"]
            scan.os_accuracy = host["os"]["accuracy"]

        for port in host["ports"]:
            result = ScanResult(
                scan_id=scan.id,
                host=host["address"],
                port=port["port"],
                protocol=port["protocol"],
                state=port["state"],
                service=port["service"],
                product=port["product"],
                version=port["version"],
                extra_info=port["extra_info"],
            )
            db.session.add(result)
            db.session.flush()  # get result.id before commit

            port_risk, port_rec = score_port(port)
            all_risk_levels.append(port_risk)

            for script in port["scripts"]:
                script_risk, script_rec = score_script_output(script)
                all_risk_levels.append(script_risk)

                cve_ids = extract_cve_ids(script["output"])
                cvss_score = None
                if cve_ids:
                    cve_info = lookup_cve(cve_ids[0], nvd_url, nvd_key)
                    cvss_score = cve_info.get("cvss_score")

                vuln = Vulnerability(
                    scan_result_id=result.id,
                    script_id=script["id"],
                    title=f"{script['id']} finding on port {port['port']}",
                    description=script["output"][:2000],
                    cve_id=cve_ids[0] if cve_ids else None,
                    cvss_score=cvss_score,
                    risk_level=script_risk,
                    recommendation=script_rec,
                )
                db.session.add(vuln)

    scan.overall_risk = highest_risk(all_risk_levels) if all_risk_levels else "Info"


# --------------------------------------------------------------------------
# Scan History
# --------------------------------------------------------------------------

@routes_bp.route("/scans/history")
@login_required
def scan_history():
    page = request.args.get("page", 1, type=int)
    per_page = 10

    query = Scan.query.filter_by(user_id=current_user.id)

    search = request.args.get("search", "").strip()
    if search:
        query = query.filter(Scan.target.ilike(f"%{search}%"))

    status_filter = request.args.get("status", "").strip()
    if status_filter:
        query = query.filter(Scan.status == status_filter)

    risk_filter = request.args.get("risk", "").strip()
    if risk_filter:
        query = query.filter(Scan.overall_risk == risk_filter)

    pagination = query.order_by(Scan.started_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template(
        "scans/history.html",
        pagination=pagination,
        scans=pagination.items,
        search=search,
        status_filter=status_filter,
        risk_filter=risk_filter,
    )


# --------------------------------------------------------------------------
# Scan Details
# --------------------------------------------------------------------------

@routes_bp.route("/scans/<int:scan_id>")
@login_required
def scan_details(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()
    results = scan.results.order_by(ScanResult.port.asc()).all()

    vulns_by_result = {}
    for r in results:
        vulns_by_result[r.id] = r.vulnerabilities.all()

    return render_template(
        "scans/details.html",
        scan=scan,
        results=results,
        vulns_by_result=vulns_by_result,
    )


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

@routes_bp.route("/reports")
@login_required
def reports():
    user_scan_ids = [s.id for s in Scan.query.filter_by(user_id=current_user.id).all()]
    all_reports = Report.query.filter(Report.scan_id.in_(user_scan_ids)).order_by(
        Report.generated_at.desc()).all() if user_scan_ids else []
    return render_template("reports.html", reports=all_reports)


@routes_bp.route("/scans/<int:scan_id>/generate-reports", methods=["POST"])
@login_required
def generate_reports(scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=current_user.id).first_or_404()

    if scan.status != "completed":
        flash("Reports can only be generated for completed scans.", "warning")
        return redirect(url_for("routes.scan_details", scan_id=scan_id))

    results = scan.results.all()
    vulns_by_result = {r.id: r.vulnerabilities.all() for r in results}

    paths = generate_all_reports(
        scan, results, vulns_by_result,
        current_app.config["REPORTS_DIR"],
        current_app.jinja_env,
    )

    for fmt, path in paths.items():
        report_row = Report(scan_id=scan.id, format=fmt, file_path=path)
        db.session.add(report_row)
    db.session.commit()

    log_event("REPORTS_GENERATED", details=f"scan_id={scan.id}",
               user_id=current_user.id, ip_address=request.remote_addr)

    flash("Reports generated in TXT, XML, HTML, and PDF formats.", "success")
    return redirect(url_for("routes.scan_details", scan_id=scan_id))


@routes_bp.route("/reports/<int:report_id>/download")
@login_required
def download_report(report_id):
    report = Report.query.get_or_404(report_id)
    scan = Scan.query.filter_by(id=report.scan_id, user_id=current_user.id).first()

    if not scan:
        abort(403)
    if not os.path.exists(report.file_path):
        abort(404)

    log_event("REPORT_DOWNLOADED", details=f"report_id={report.id}",
               user_id=current_user.id, ip_address=request.remote_addr)

    return send_file(report.file_path, as_attachment=True)


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

@routes_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        current_user.dark_mode = bool(request.form.get("dark_mode"))
        db.session.commit()
        flash("Settings updated.", "success")
        return redirect(url_for("routes.settings"))

    return render_template("settings.html")
