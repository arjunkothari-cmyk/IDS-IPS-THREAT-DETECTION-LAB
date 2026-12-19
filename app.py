"""IDS-IPS Threat Detection Lab — Flask application factory, routes, auth, SSE, and CLI."""

from __future__ import annotations

import json
import os
import queue
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy import desc, func

from config import BaseConfig, CONFIG_MAP
from detection_engine import DetectionEngine
from exports import alerts_to_csv, alerts_to_json
from models import (
    AclRule,
    Alert,
    AuditLog,
    BlockedIP,
    CaseStudy,
    Device,
    HsrpEvent,
    Link,
    SimulationRun,
    TrafficSample,
    User,
    Vlan,
    db,
    utcnow,
)
from netlogic import (
    AclEvaluator,
    HsrpStateMachine,
    OspfModel,
    ResilienceAnalyzer,
    StpEtherChannelModel,
)
from network_topology import (
    ACL_DEFINITIONS,
    DEVICES,
    LINKS,
    OSPF_CONFIG,
    SERVICES,
    VLANS,
    get_device_map,
    get_running_config_excerpt,
    get_topology_payload,
)
from simulator import (
    CASE_STUDIES,
    build_50_attack_plan,
    fire_attack_spec,
    generate_benign_samples,
    generate_seed_alerts,
)


# ---------------------------------------------------------------------------
# SSE Broadcaster (in-memory, single-worker safe)
# ---------------------------------------------------------------------------
class EventBroker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event_type: str, data: dict) -> None:
        msg = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
        with self._lock:
            dead = []
            for q in self._subscribers:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)


# ---------------------------------------------------------------------------
# Lab Runtime State
# ---------------------------------------------------------------------------
class LabRuntime:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.engine = DetectionEngine(mode=BaseConfig.DEFAULT_SENSOR_MODE)
        self.acl = AclEvaluator()
        self.hsrp = HsrpStateMachine()
        self.ospf = OspfModel()
        self.stp = StpEtherChannelModel()
        self.resilience = ResilienceAnalyzer()
        self.broker = EventBroker()
        self.failed_devices: set[str] = set()
        self.failed_links: set[str] = set()
        self.degraded_bundles: dict[str, int] = {}
        self.active_sim_id: int | None = None
        self.active_sim_thread: threading.Thread | None = None
        self.login_attempts: dict[str, deque] = defaultdict(deque)
        self.resilience_cache: dict = self.resilience.analyze()

    def reset_chaos(self) -> None:
        with self.lock:
            self.failed_devices.clear()
            self.failed_links.clear()
            self.degraded_bundles.clear()
            self.hsrp.reset()
            self.acl.reset_counters()
            self.engine.reset_state()


# ---------------------------------------------------------------------------
# DB Seeding
# ---------------------------------------------------------------------------
def seed_database(app: Flask, force: bool = False) -> None:
    """Populate initial demo user, topology tables, ACLs, ~200 seed alerts, and 3 case studies."""
    with app.app_context():
        db.create_all()

        # Users
        if not User.query.filter_by(username=app.config["DEMO_USERNAME"]).first():
            user = User(username=app.config["DEMO_USERNAME"], role=app.config["DEMO_ROLE"])
            user.set_password(app.config["DEMO_PASSWORD"])
            db.session.add(user)

        # Devices
        if force or Device.query.count() == 0:
            Device.query.delete()
            for d in DEVICES:
                db.session.add(
                    Device(
                        id=d["id"],
                        hostname=d["hostname"],
                        layer=d["layer"],
                        device_type=d["device_type"],
                        model=d["model"],
                        role=d["role"],
                        mgmt_ip=d["mgmt_ip"],
                        loopback_ip=d["loopback_ip"],
                        status="UP",
                        ssh_only=d["ssh_only"],
                        telnet_disabled=d["telnet_disabled"],
                        metadata_json=json.dumps({
                            "vlan": d["vlan"],
                            "enterprise_boundary": d["enterprise_boundary"],
                            "x": d["x"],
                            "y": d["y"],
                            "interfaces": d["interfaces"],
                        }),
                    )
                )

        # Links
        if force or Link.query.count() == 0:
            Link.query.delete()
            for l in LINKS:
                db.session.add(
                    Link(
                        id=l["id"],
                        source_id=l["source"],
                        target_id=l["target"],
                        source_port=l["src_port"],
                        target_port=l["dst_port"],
                        link_type=l["type"],
                        bundle_id=l["bundle"],
                        subnet=l["subnet"],
                        cost=l["cost"],
                        status="UP",
                    )
                )

        # VLANs
        if force or Vlan.query.count() == 0:
            Vlan.query.delete()
            for v in VLANS:
                db.session.add(
                    Vlan(
                        id=v["id"],
                        name=v["name"],
                        subnet=v["subnet"],
                        gateway=v["gateway"],
                        dist1_ip=v["dist1_ip"],
                        dist2_ip=v["dist2_ip"],
                        hsrp_active=v["hsrp_active"],
                        hsrp_standby=v["hsrp_standby"],
                        stp_root_primary=v["stp_root_primary"],
                        stp_root_secondary=v["stp_root_secondary"],
                        acl_name=v["acl_name"],
                    )
                )

        # ACL Rules
        if force or AclRule.query.count() == 0:
            AclRule.query.delete()
            for acl_name, rules in ACL_DEFINITIONS.items():
                for r in rules:
                    db.session.add(
                        AclRule(
                            acl_name=acl_name,
                            seq=r["seq"],
                            action=r["action"],
                            protocol=r["protocol"],
                            src=r["src"],
                            dst=r["dst"],
                            port_spec=r.get("port_spec"),
                            established=bool(r.get("established", False)),
                            log=bool(r.get("log", False)),
                            description=r.get("description", ""),
                            hit_count=0,
                        )
                    )

        # Case Studies
        if force or CaseStudy.query.count() == 0:
            CaseStudy.query.delete()
            for cs in CASE_STUDIES:
                db.session.add(
                    CaseStudy(
                        id=cs["id"],
                        title=cs["title"],
                        summary=cs["summary"],
                        severity=cs["severity"],
                        mitre_ids=cs["mitre_ids"],
                        attacker_ip=cs["attacker_ip"],
                        target_ip=cs["target_ip"],
                        attack_path_json=json.dumps(cs["attack_path"]),
                        steps_json=json.dumps(cs["steps"]),
                        lesson=cs["lesson"],
                    )
                )

        # Seed historical alerts (~200)
        if force or Alert.query.count() == 0:
            Alert.query.delete()
            for row in generate_seed_alerts(200):
                db.session.add(Alert(**row))

        # Seed benign traffic samples
        if force or TrafficSample.query.count() == 0:
            TrafficSample.query.delete()
            for s in generate_benign_samples(24):
                db.session.add(TrafficSample(**s))

        # Seed a couple of active blocked IPs so dashboard looks realistic
        if force or BlockedIP.query.count() == 0:
            BlockedIP.query.delete()
            now = utcnow()
            for ip, reason, rid, sensor, drops in [
                ("198.51.100.23", "IPS-1001: SYN Port Scan from 198.51.100.23", "IPS-1001", "IPS-1", 42),
                ("192.0.2.44", "IPS-1003: SQL Injection targeting WEB-SRV", "IPS-1003", "IPS-1", 17),
            ]:
                db.session.add(
                    BlockedIP(
                        ip=ip,
                        reason=reason,
                        rule_id=rid,
                        sensor=sensor,
                        blocked_at=now - timedelta(minutes=3),
                        expires_at=now + timedelta(minutes=12),
                        dropped_count=drops,
                        active=True,
                    )
                )

        db.session.commit()


# ---------------------------------------------------------------------------
# Alert Filtering Helper
# ---------------------------------------------------------------------------
def _apply_alert_filters(query, args):
    atype = (args.get("type") or "").strip()
    severity = (args.get("severity") or "").strip().upper()
    status = (args.get("status") or "").strip().upper()
    sensor = (args.get("sensor") or "").strip()
    q = (args.get("q") or "").strip()
    vlan = args.get("vlan", "").strip()

    if atype:
        query = query.filter(Alert.type == atype)
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    if sensor:
        query = query.filter(Alert.sensor == sensor)
    if vlan.isdigit():
        query = query.filter(Alert.vlan == int(vlan))
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Alert.src_ip.ilike(like))
            | (Alert.dst_ip.ilike(like))
            | (Alert.title.ilike(like))
            | (Alert.rule_id.ilike(like))
            | (Alert.mitre_ids.ilike(like))
        )
    return query


def _log_audit(actor: str, action: str, target: str = "", details: str = "") -> None:
    db.session.add(AuditLog(actor=actor, action=action, target=target, details=details))
    db.session.commit()


# ---------------------------------------------------------------------------
# App Factory
# ---------------------------------------------------------------------------
def create_app(config_name: str | None = None) -> Flask:
    env = config_name or os.environ.get("FLASK_ENV", "development")
    app = Flask(__name__)
    app.config.from_object(CONFIG_MAP.get(env, CONFIG_MAP["development"]))

    os.makedirs(os.path.join(app.root_path, "instance"), exist_ok=True)
    db.init_app(app)

    runtime = LabRuntime()
    app.extensions["lab_runtime"] = runtime

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.login_message_category = "info"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("login", next=request.path))

    # Security Headers & CSRF Token Generation
    @app.before_request
    def ensure_csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(24)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "font-src 'self' data:;"
        )
        return response

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config["APP_NAME"],
            "app_subtitle": app.config["APP_SUBTITLE"],
            "banner_text": app.config["BANNER_TEXT"],
            "csrf_token": session.get("csrf_token", ""),
            "sensor_mode": runtime.engine.mode,
        }

    def verify_csrf():
        if app.config.get("TESTING"):
            return True
        token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        return bool(token and secrets.compare_digest(token, session.get("csrf_token", "")))

    def require_analyst():
        if not current_user.is_authenticated or not current_user.is_analyst:
            return jsonify({"error": "Analyst role required"}), 403
        return None

    # ------------------------------------------------------------------
    # Error Handlers (no stack traces leaked)
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def not_found(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found"}), 404
        return render_template("login.html", error="Page not found."), 404

    @app.errorhandler(500)
    def server_error(err):
        db.session.rollback()
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template("login.html", error="An unexpected error occurred."), 500

    # ------------------------------------------------------------------
    # Health Check (public)
    # ------------------------------------------------------------------
    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok", "mode": runtime.engine.mode, "simulation_only": True}), 200

    # ------------------------------------------------------------------
    # Auth Routes
    # ------------------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        error = None
        if request.method == "POST":
            client_ip = request.remote_addr or "local"
            now = time.time()
            dq = runtime.login_attempts[client_ip]
            win = app.config["LOGIN_WINDOW_SECONDS"]
            while dq and dq[0] < now - win:
                dq.popleft()
            if len(dq) >= app.config["LOGIN_MAX_ATTEMPTS"]:
                error = "Too many login attempts. Please wait a few minutes."
            else:
                username = (request.form.get("username") or "").strip()
                password = request.form.get("password") or ""
                user = User.query.filter_by(username=username).first()
                if user and user.check_password(password):
                    dq.clear()
                    login_user(user)
                    _log_audit(user.username, "LOGIN", "SOC", "Successful login")
                    nxt = request.args.get("next")
                    if nxt and nxt.startswith("/") and not nxt.startswith("//"):
                        return redirect(nxt)
                    return redirect(url_for("dashboard"))
                dq.append(now)
                error = "Invalid username or password."
        return render_template("login.html", error=error)

    @app.route("/logout", methods=["POST", "GET"])
    @login_required
    def logout():
        _log_audit(current_user.username, "LOGOUT", "SOC", "User logged out")
        logout_user()
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # HTML Pages (6 core pages inside sidebar)
    # ------------------------------------------------------------------
    @app.route("/")
    @login_required
    def dashboard():
        return render_template("dashboard.html", active_page="dashboard")

    @app.route("/topology")
    @login_required
    def topology():
        return render_template("topology.html", active_page="topology")

    @app.route("/alerts")
    @login_required
    def alerts_page():
        return render_template("alerts.html", active_page="alerts")

    @app.route("/vlan-routing")
    @login_required
    def vlan_routing():
        return render_template("vlan_routing.html", active_page="vlan_routing")

    @app.route("/servers")
    @login_required
    def servers_page():
        return render_template("servers.html", active_page="servers")

    @app.route("/demo")
    @login_required
    def demo_page():
        return render_template("demo.html", active_page="demo")

    @app.route("/how-it-works-hinglish")
    @login_required
    def how_it_works_hinglish():
        return render_template("how_it_works_hinglish.html", active_page="hinglish")

    # ------------------------------------------------------------------
    # API: Dashboard Stats & MITRE Coverage
    # ------------------------------------------------------------------
    @app.route("/api/stats")
    @login_required
    def api_stats():
        now = utcnow()
        cutoff_24h = now - timedelta(hours=24)

        total_alerts_24h = Alert.query.filter(Alert.created_at >= cutoff_24h).count()
        active_alerts = Alert.query.filter(Alert.status.in_(["NEW", "DETECTED", "BLOCKED"])).count()
        blocked_ips_count = BlockedIP.query.filter_by(active=True).count()
        avg_mttd = db.session.query(func.avg(Alert.mttd_ms)).scalar() or 0
        avg_mttb = db.session.query(func.avg(Alert.mttb_ms)).filter(Alert.mttb_ms.isnot(None)).scalar() or 0

        # Devices Up
        total_devs = len(DEVICES)
        devices_up = total_devs - len(runtime.failed_devices)

        # OSPF / HSRP / EtherChannel / Resilience
        ospf_state = runtime.ospf.compute(runtime.failed_devices, runtime.failed_links)
        hsrp_status = runtime.hsrp.get_status()
        hsrp_active_d1 = sum(1 for g in hsrp_status if g["active"] == "DIST-SW1")
        hsrp_active_d2 = sum(1 for g in hsrp_status if g["active"] == "DIST-SW2")
        stp_state = runtime.stp.compute(runtime.failed_devices, runtime.failed_links, runtime.degraded_bundles)
        res = runtime.resilience_cache

        # Breakdown charts
        by_type_rows = db.session.query(Alert.type, func.count(Alert.id)).group_by(Alert.type).all()
        by_sev_rows = db.session.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
        top_attackers_rows = (
            db.session.query(Alert.src_ip, func.count(Alert.id).label("cnt"))
            .group_by(Alert.src_ip)
            .order_by(desc("cnt"))
            .limit(6)
            .all()
        )
        by_vlan_rows = (
            db.session.query(Alert.vlan, func.count(Alert.id))
            .filter(Alert.vlan.isnot(None))
            .group_by(Alert.vlan)
            .order_by(Alert.vlan)
            .all()
        )

        # Alerts per hour (last 12 buckets for crisp chart)
        buckets = []
        recent_alerts = Alert.query.filter(Alert.created_at >= now - timedelta(hours=12)).all()
        for h in range(11, -1, -1):
            start = now - timedelta(hours=h + 1)
            end = now - timedelta(hours=h)
            cnt = sum(1 for a in recent_alerts if start <= a.created_at < end)
            buckets.append({"label": end.strftime("%H:%M"), "count": cnt})

        # Fired MITRE IDs
        fired_mitre = set()
        for (m_str,) in db.session.query(Alert.mitre_ids).all():
            for m in (m_str or "").split(","):
                m = m.strip()
                if m:
                    fired_mitre.add(m)
        mitre_catalog = runtime.engine.get_mitre_catalog()
        for t in mitre_catalog:
            t["fired"] = t["id"] in fired_mitre

        # SSH-only Management Plane Compliance
        infra_devs = [d for d in DEVICES if d["device_type"] in ("router", "mls", "switch", "ips", "ids", "wlc", "voip")]
        ssh_compliant = sum(1 for d in infra_devs if d.get("ssh_only") and d.get("telnet_disabled"))
        compliance_pct = round((ssh_compliant / len(infra_devs)) * 100, 1) if infra_devs else 100.0

        # Service Health Row (8 services)
        service_rows = []
        for s in SERVICES:
            active_cnt = Alert.query.filter(
                Alert.dst_ip == s["ip"],
                Alert.status.in_(["NEW", "DETECTED", "BLOCKED"]),
            ).count()
            dev_down = s["host"] in runtime.failed_devices
            status = "DOWN" if dev_down else ("ALERT" if active_cnt > 0 else "UP")
            service_rows.append({**s, "status": status, "active_alerts": active_cnt})

        # Recent ticker alerts
        ticker = [a.to_dict() for a in Alert.query.order_by(desc(Alert.created_at)).limit(8).all()]

        return jsonify({
            "mode": runtime.engine.mode,
            "kpis": {
                "active_alerts": active_alerts,
                "blocked_ips": blocked_ips_count,
                "attacks_24h": total_alerts_24h,
                "mttd_ms": round(avg_mttd, 1),
                "mttb_ms": round(avg_mttb, 1),
                "devices_up": devices_up,
                "devices_total": total_devs,
                "ospf_up": ospf_state["up"],
                "ospf_total": ospf_state["total"],
                "hsrp_active_d1": hsrp_active_d1,
                "hsrp_active_d2": hsrp_active_d2,
                "etherchannels_up": stp_state["up"],
                "etherchannels_total": stp_state["total"],
                "resilience_score": res["score"],
                "spof_count": res["spof_count"],
            },
            "charts": {
                "timeline": buckets,
                "by_type": [{"label": k, "value": v} for k, v in by_type_rows],
                "by_severity": [{"label": k, "value": v} for k, v in by_sev_rows],
                "top_attackers": [{"label": k, "value": v} for k, v in top_attackers_rows],
                "by_vlan": [{"label": f"VLAN {k}", "value": v} for k, v in by_vlan_rows],
            },
            "mitre": mitre_catalog,
            "compliance": {
                "score": compliance_pct,
                "compliant": ssh_compliant,
                "total": len(infra_devs),
                "devices": [
                    {"id": d["id"], "hostname": d["hostname"], "ssh_only": d["ssh_only"], "telnet_disabled": d["telnet_disabled"]}
                    for d in infra_devs
                ],
            },
            "services": service_rows,
            "ticker": ticker,
        })

    # ------------------------------------------------------------------
    # API: Topology & Device Drawer
    # ------------------------------------------------------------------
    @app.route("/api/topology")
    @login_required
    def api_topology():
        payload = get_topology_payload()
        for d in payload["devices"]:
            d["status"] = "DOWN" if d["id"] in runtime.failed_devices else "UP"
        for l in payload["links"]:
            if l["id"] in runtime.failed_links or l["source"] in runtime.failed_devices or l["target"] in runtime.failed_devices:
                l["status"] = "DOWN"
            elif runtime.degraded_bundles.get(l["id"], 0) > 0:
                l["status"] = "DEGRADED"
            else:
                l["status"] = "UP"

        payload["ospf_state"] = runtime.ospf.compute(runtime.failed_devices, runtime.failed_links)
        payload["hsrp_status"] = runtime.hsrp.get_status()
        payload["hsrp_events"] = [e.to_dict() for e in HsrpEvent.query.order_by(desc(HsrpEvent.created_at)).limit(20).all()]
        payload["stp_state"] = runtime.stp.compute(runtime.failed_devices, runtime.failed_links, runtime.degraded_bundles)
        payload["resilience"] = runtime.resilience_cache
        payload["mode"] = runtime.engine.mode
        return jsonify(payload)

    @app.route("/api/devices/<device_id>")
    @login_required
    def api_device_detail(device_id: str):
        dmap = get_device_map()
        dev = dmap.get(device_id)
        if not dev:
            return jsonify({"error": "Device not found"}), 404
        dev["status"] = "DOWN" if device_id in runtime.failed_devices else "UP"
        dev["running_config"] = get_running_config_excerpt(device_id)

        ospf_state = runtime.ospf.compute(runtime.failed_devices, runtime.failed_links)
        dev["ospf_neighbors"] = [
            n for n in ospf_state["neighbors"] if n["local"] == device_id or n["neighbor"] == device_id
        ]
        hsrp_all = runtime.hsrp.get_status()
        if device_id in ("DIST-SW1", "DIST-SW2"):
            dev["hsrp_groups"] = [
                {
                    "group_id": g["group_id"],
                    "vlan": g["vlan"],
                    "vip": g["vip"],
                    "state": g["members"][device_id]["state"],
                    "priority": g["members"][device_id]["priority"],
                }
                for g in hsrp_all
            ]
        else:
            dev["hsrp_groups"] = []

        dev["recent_alerts"] = [
            a.to_dict()
            for a in Alert.query.filter(
                (Alert.dst_ip == dev["mgmt_ip"]) | (Alert.src_ip == dev["mgmt_ip"]) | (Alert.sensor == device_id)
            )
            .order_by(desc(Alert.created_at))
            .limit(8)
            .all()
        ]
        return jsonify(dev)

    # ------------------------------------------------------------------
    # API: VLAN, ACL Matrix, ACL Packet Tracer
    # ------------------------------------------------------------------
    @app.route("/api/vlan-routing")
    @login_required
    def api_vlan_routing():
        ospf_state = runtime.ospf.compute(runtime.failed_devices, runtime.failed_links)
        hsrp_status = runtime.hsrp.get_status()
        stp_state = runtime.stp.compute(runtime.failed_devices, runtime.failed_links, runtime.degraded_bundles)
        hsrp_events = [e.to_dict() for e in HsrpEvent.query.order_by(desc(HsrpEvent.created_at)).limit(25).all()]
        return jsonify({
            "vlans": VLANS,
            "acl_matrix": runtime.acl.build_vlan_matrix(),
            "acls": runtime.acl.get_rules(),
            "ospf": ospf_state,
            "hsrp": hsrp_status,
            "hsrp_events": hsrp_events,
            "stp": stp_state,
            "resilience": runtime.resilience_cache,
        })

    @app.route("/api/acl/test", methods=["POST"])
    @login_required
    def api_acl_test():
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        acl_name = str(data.get("acl_name") or "GUEST-IN").strip().upper()
        src_ip = str(data.get("src_ip") or "").strip()
        dst_ip = str(data.get("dst_ip") or "").strip()
        protocol = str(data.get("protocol") or "tcp").strip().lower()
        port_raw = data.get("dst_port")
        dst_port = int(port_raw) if str(port_raw or "").isdigit() else None
        established = bool(data.get("established", False))

        if not src_ip or not dst_ip:
            return jsonify({"error": "src_ip and dst_ip are required"}), 400
        result = runtime.acl.evaluate(acl_name, src_ip, dst_ip, protocol, dst_port, established=established)
        return jsonify(result)

    # ------------------------------------------------------------------
    # API: Alerts, Actions, Exports
    # ------------------------------------------------------------------
    @app.route("/api/alerts")
    @login_required
    def api_alerts():
        page = max(1, request.args.get("page", 1, type=int))
        per_page = min(100, max(5, request.args.get("per_page", 25, type=int)))
        sort = request.args.get("sort", "created_at")
        order = request.args.get("order", "desc")

        sort_map = {
            "created_at": Alert.created_at,
            "severity": Alert.severity,
            "type": Alert.type,
            "status": Alert.status,
            "src_ip": Alert.src_ip,
            "dst_ip": Alert.dst_ip,
            "sensor": Alert.sensor,
        }
        col = sort_map.get(sort, Alert.created_at)
        query = _apply_alert_filters(Alert.query, request.args)
        query = query.order_by(col.asc() if order == "asc" else desc(col))

        total = query.count()
        items = query.offset((page - 1) * per_page).limit(per_page).all()
        return jsonify({
            "items": [a.to_dict() for a in items],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": max(1, (total + per_page - 1) // per_page),
        })

    @app.route("/api/alerts/export.csv")
    @login_required
    def api_alerts_export_csv():
        query = _apply_alert_filters(Alert.query, request.args).order_by(desc(Alert.created_at))
        csv_data = alerts_to_csv(query.all())
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=idsips_alerts.csv"},
        )

    @app.route("/api/alerts/export.json")
    @login_required
    def api_alerts_export_json():
        query = _apply_alert_filters(Alert.query, request.args).order_by(desc(Alert.created_at))
        json_data = alerts_to_json(query.all(), filters=dict(request.args))
        return Response(
            json_data,
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=idsips_alerts.json"},
        )

    @app.route("/api/alerts/<int:alert_id>/action", methods=["POST"])
    @login_required
    def api_alert_action(alert_id: int):
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        alert = db.session.get(Alert, alert_id)
        if not alert:
            return jsonify({"error": "Alert not found"}), 404
        data = request.get_json(silent=True) or {}
        action = str(data.get("action") or "").upper()
        if action not in ("BLOCK", "UNBLOCK", "ACKNOWLEDGE", "RESOLVE"):
            return jsonify({"error": "Invalid action"}), 400

        if action == "BLOCK":
            if alert.src_ip in runtime.engine.whitelist:
                return jsonify({"error": "Cannot block whitelisted infrastructure IP"}), 400
            alert.status = "BLOCKED"
            alert.action = "BLOCKED"
            existing = BlockedIP.query.filter_by(ip=alert.src_ip).first()
            if existing:
                existing.active = True
                existing.reason = f"Manual block from alert #{alert.id}"
                existing.expires_at = utcnow() + timedelta(seconds=BaseConfig.BLOCK_TTL_SECONDS)
            else:
                db.session.add(
                    BlockedIP(
                        ip=alert.src_ip,
                        reason=f"Manual block from alert #{alert.id}",
                        rule_id=alert.rule_id,
                        sensor=alert.sensor,
                        expires_at=utcnow() + timedelta(seconds=BaseConfig.BLOCK_TTL_SECONDS),
                        active=True,
                    )
                )
            runtime.engine.manual_block(alert.src_ip, f"Alert #{alert.id}", actor=current_user.username)
        elif action == "UNBLOCK":
            existing = BlockedIP.query.filter_by(ip=alert.src_ip).first()
            if existing:
                existing.active = False
            runtime.engine.manual_unblock(alert.src_ip, actor=current_user.username)
            alert.status = "DETECTED"
            alert.action = "DETECTED"
        elif action == "ACKNOWLEDGE":
            alert.status = "ACKNOWLEDGED"
        elif action == "RESOLVE":
            alert.status = "RESOLVED"

        db.session.commit()
        _log_audit(current_user.username, f"ALERT_{action}", f"alert:{alert.id}", f"src={alert.src_ip}")
        runtime.broker.publish("alert_update", alert.to_dict())
        return jsonify(alert.to_dict())

    # ------------------------------------------------------------------
    # API: Blocklist & Mode Toggle
    # ------------------------------------------------------------------
    @app.route("/api/blocklist", methods=["GET", "POST", "DELETE"])
    @login_required
    def api_blocklist():
        if request.method == "GET":
            rows = BlockedIP.query.order_by(desc(BlockedIP.active), desc(BlockedIP.blocked_at)).all()
            return jsonify({"items": [r.to_dict() for r in rows]})

        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        ip = str(data.get("ip") or request.args.get("ip") or "").strip()
        if not ip:
            return jsonify({"error": "IP address is required"}), 400

        if request.method == "POST":
            if ip in runtime.engine.whitelist:
                return jsonify({"error": "IP is whitelisted and cannot be blocked"}), 400
            reason = str(data.get("reason") or "Manual analyst block").strip()
            row = BlockedIP.query.filter_by(ip=ip).first()
            if row:
                row.active = True
                row.reason = reason
                row.blocked_at = utcnow()
                row.expires_at = utcnow() + timedelta(seconds=BaseConfig.BLOCK_TTL_SECONDS)
            else:
                row = BlockedIP(
                    ip=ip,
                    reason=reason,
                    rule_id="MANUAL",
                    sensor="IPS-1",
                    expires_at=utcnow() + timedelta(seconds=BaseConfig.BLOCK_TTL_SECONDS),
                    active=True,
                )
                db.session.add(row)
            db.session.commit()
            runtime.engine.manual_block(ip, reason, actor=current_user.username)
            _log_audit(current_user.username, "MANUAL_BLOCK", ip, reason)
            return jsonify(row.to_dict()), 201

        # DELETE
        row = BlockedIP.query.filter_by(ip=ip).first()
        if not row:
            return jsonify({"error": "IP not found in blocklist"}), 404
        row.active = False
        db.session.commit()
        runtime.engine.manual_unblock(ip, actor=current_user.username)
        _log_audit(current_user.username, "MANUAL_UNBLOCK", ip, "Removed from active blocklist")
        return jsonify({"status": "unblocked", "ip": ip})

    @app.route("/api/mode", methods=["GET", "POST"])
    @login_required
    def api_mode():
        if request.method == "GET":
            return jsonify({"mode": runtime.engine.mode})
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode") or "").upper()
        if mode not in ("IDS", "IPS"):
            return jsonify({"error": "Mode must be IDS or IPS"}), 400
        runtime.engine.set_mode(mode, actor=current_user.username)
        _log_audit(current_user.username, "MODE_CHANGE", mode, f"Switched global mode to {mode}")
        runtime.broker.publish("mode", {"mode": mode})
        return jsonify({"mode": mode})

    # ------------------------------------------------------------------
    # API: SSE Stream
    # ------------------------------------------------------------------
    @app.route("/api/stream")
    @login_required
    def api_stream():
        def generate():
            q = runtime.broker.subscribe()
            try:
                yield f"event: hello\ndata: {json.dumps({'mode': runtime.engine.mode})}\n\n"
                while True:
                    try:
                        msg = q.get(timeout=app.config["SSE_HEARTBEAT_SECONDS"])
                        yield msg
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                runtime.broker.unsubscribe(q)

        return Response(
            stream_with_context(generate()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    # ------------------------------------------------------------------
    # API: Live 50-Attack Simulation & Status
    # ------------------------------------------------------------------
    def _run_sim_worker(run_id: int, mode: str, seed: int, delay_sec: float):
        with app.app_context():
            sim_engine = DetectionEngine(mode=mode)
            plan = build_50_attack_plan(seed=seed)
            breakdown: dict[str, int] = defaultdict(int)
            detected = 0
            blocked = 0
            mttds: list[int] = []
            mttbs: list[int] = []
            base_ts = time.time()

            run = db.session.get(SimulationRun, run_id)
            if not run:
                return

            for idx, spec in enumerate(plan, start=1):
                emitted = fire_attack_spec(sim_engine, spec, base_ts=base_ts + idx * 0.8)
                breakdown[spec["attack_type"]] += 1

                for a in emitted:
                    detected += 1
                    is_blk = a["action"] in ("BLOCKED", "ACL_BLOCKED")
                    if is_blk:
                        blocked += 1
                    if a.get("mttd_ms"):
                        mttds.append(a["mttd_ms"])
                    if a.get("mttb_ms"):
                        mttbs.append(a["mttb_ms"])

                    alert_row = Alert(
                        rule_id=a["rule_id"],
                        type=a["type"],
                        title=a["title"],
                        severity=a["severity"],
                        confidence=a["confidence"],
                        status=a["status"],
                        action=a["action"],
                        src_ip=a["src_ip"],
                        dst_ip=a["dst_ip"],
                        vlan=a["vlan"],
                        sensor=a["sensor"],
                        mitre_ids=",".join(a["mitre_ids"]),
                        explanation=a["explanation"],
                        evidence_json=json.dumps(a["evidence"]),
                        source="sim",
                        simulation_run_id=run_id,
                        mttd_ms=a.get("mttd_ms"),
                        mttb_ms=a.get("mttb_ms"),
                    )
                    db.session.add(alert_row)

                    if is_blk:
                        blk = BlockedIP.query.filter_by(ip=a["src_ip"]).first()
                        if blk:
                            blk.active = True
                            blk.dropped_count += 5
                        else:
                            db.session.add(
                                BlockedIP(
                                    ip=a["src_ip"],
                                    reason=f"{a['rule_id']}: {a['title']}",
                                    rule_id=a["rule_id"],
                                    sensor=a["sensor"],
                                    expires_at=utcnow() + timedelta(seconds=BaseConfig.BLOCK_TTL_SECONDS),
                                    dropped_count=5,
                                    active=True,
                                )
                            )
                    db.session.commit()
                    runtime.broker.publish("alert", alert_row.to_dict())

                run.completed_attacks = idx
                run.detected_count = detected
                run.blocked_count = blocked
                run.mttd_ms = (sum(mttds) / len(mttds)) if mttds else None
                run.mttb_ms = (sum(mttbs) / len(mttbs)) if mttbs else None
                run.breakdown_json = json.dumps(dict(breakdown))
                db.session.commit()

                runtime.broker.publish("sim_progress", run.to_dict())
                if delay_sec > 0:
                    time.sleep(delay_sec)

            run.status = "COMPLETED"
            run.finished_at = utcnow()
            db.session.commit()
            runtime.broker.publish("sim_complete", run.to_dict())

    @app.route("/api/simulate/attack", methods=["POST"])
    @login_required
    def api_simulate_attack():
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode") or runtime.engine.mode).upper()
        if mode not in ("IDS", "IPS"):
            mode = runtime.engine.mode
        seed_val = data.get("seed")
        seed = int(seed_val) if str(seed_val or "").isdigit() else int(time.time()) % 100000
        sync = bool(data.get("sync", False))

        run = SimulationRun(mode=mode, seed=seed, status="RUNNING", total_attacks=50)
        db.session.add(run)
        db.session.commit()
        runtime.active_sim_id = run.id
        _log_audit(current_user.username, "SIM_START", f"run:{run.id}", f"mode={mode}, seed={seed}")

        if sync:
            _run_sim_worker(run.id, mode, seed, delay_sec=0.0)
            db.session.refresh(run)
            return jsonify(run.to_dict()), 200

        t = threading.Thread(target=_run_sim_worker, args=(run.id, mode, seed, 0.25), daemon=True)
        runtime.active_sim_thread = t
        t.start()
        return jsonify(run.to_dict()), 202

    @app.route("/api/simulate/status")
    @login_required
    def api_simulate_status():
        run_id = request.args.get("run_id", type=int) or runtime.active_sim_id
        run = db.session.get(SimulationRun, run_id) if run_id else SimulationRun.query.order_by(desc(SimulationRun.started_at)).first()
        if not run:
            return jsonify({"status": "IDLE", "total_attacks": 50, "completed_attacks": 0})
        return jsonify(run.to_dict())

    # ------------------------------------------------------------------
    # API: Case Studies
    # ------------------------------------------------------------------
    @app.route("/api/cases")
    @login_required
    def api_cases():
        cases = CaseStudy.query.order_by(CaseStudy.id).all()
        return jsonify({"items": [c.to_dict() for c in cases]})

    @app.route("/api/cases/<case_id>")
    @login_required
    def api_case_detail(case_id: str):
        cs = db.session.get(CaseStudy, case_id)
        if not cs:
            return jsonify({"error": "Case study not found"}), 404
        return jsonify(cs.to_dict())

    # ------------------------------------------------------------------
    # API: HSRP Fail/Recover & Chaos Console
    # ------------------------------------------------------------------
    def _persist_hsrp_events(changes: list[dict]) -> None:
        for ch in changes:
            db.session.add(
                HsrpEvent(
                    group_id=ch["group_id"],
                    device_id=ch["device_id"],
                    old_state=ch["old_state"],
                    new_state=ch["new_state"],
                    reason=ch["reason"],
                )
            )
        db.session.commit()

    @app.route("/api/hsrp/fail", methods=["POST"])
    @login_required
    def api_hsrp_fail():
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        device_id = str(data.get("device_id") or "").strip()
        group_id = data.get("group_id")
        if device_id in ("DIST-SW1", "DIST-SW2"):
            runtime.failed_devices.add(device_id)
            changes = runtime.hsrp.fail_device(device_id)
        elif group_id is not None:
            changes = runtime.hsrp.fail_group(int(group_id), device_id or None)
        else:
            return jsonify({"error": "Specify device_id or group_id"}), 400
        _persist_hsrp_events(changes)
        _log_audit(current_user.username, "HSRP_FAIL", device_id or f"group:{group_id}", f"{len(changes)} state transitions")
        runtime.broker.publish("topology_update", {"reason": "hsrp_fail", "changes": changes})
        return jsonify({"changes": changes, "hsrp": runtime.hsrp.get_status()})

    @app.route("/api/hsrp/recover", methods=["POST"])
    @login_required
    def api_hsrp_recover():
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        device_id = str(data.get("device_id") or "").strip()
        group_id = data.get("group_id")
        if device_id in ("DIST-SW1", "DIST-SW2"):
            runtime.failed_devices.discard(device_id)
            changes = runtime.hsrp.recover_device(device_id)
        elif group_id is not None:
            changes = runtime.hsrp.recover_group(int(group_id), device_id or None)
        else:
            return jsonify({"error": "Specify device_id or group_id"}), 400
        _persist_hsrp_events(changes)
        _log_audit(current_user.username, "HSRP_RECOVER", device_id or f"group:{group_id}", f"{len(changes)} state transitions")
        runtime.broker.publish("topology_update", {"reason": "hsrp_recover", "changes": changes})
        return jsonify({"changes": changes, "hsrp": runtime.hsrp.get_status()})

    @app.route("/api/chaos", methods=["POST"])
    @login_required
    def api_chaos():
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        data = request.get_json(silent=True) or {}
        target_type = str(data.get("target_type") or "device").lower()
        target_id = str(data.get("target_id") or "").strip()
        action = str(data.get("action") or "fail").lower()

        changes: list[dict] = []
        if target_type == "device":
            if action == "fail":
                runtime.failed_devices.add(target_id)
                if target_id in ("DIST-SW1", "DIST-SW2"):
                    changes = runtime.hsrp.fail_device(target_id)
            else:
                runtime.failed_devices.discard(target_id)
                if target_id in ("DIST-SW1", "DIST-SW2"):
                    changes = runtime.hsrp.recover_device(target_id)
        elif target_type == "link":
            if action == "fail":
                runtime.failed_links.add(target_id)
            else:
                runtime.failed_links.discard(target_id)
            # Trigger HSRP uplink tracking if core-to-dist link fails
            if target_id in ("L-R1-D1", "L-R2-D1"):
                d1_up = not ("L-R1-D1" in runtime.failed_links and "L-R2-D1" in runtime.failed_links)
                changes = runtime.hsrp.set_uplink_status("DIST-SW1", d1_up)
            elif target_id in ("L-R1-D2", "L-R2-D2"):
                d2_up = not ("L-R1-D2" in runtime.failed_links and "L-R2-D2" in runtime.failed_links)
                changes = runtime.hsrp.set_uplink_status("DIST-SW2", d2_up)
        elif target_type == "bundle":
            if action == "fail":
                runtime.degraded_bundles[target_id] = 1
            else:
                runtime.degraded_bundles.pop(target_id, None)
        else:
            return jsonify({"error": "target_type must be device, link, or bundle"}), 400

        if changes:
            _persist_hsrp_events(changes)
        _log_audit(current_user.username, f"CHAOS_{action.upper()}", f"{target_type}:{target_id}", "Injected failure/recovery")
        runtime.broker.publish("topology_update", {"reason": "chaos", "target_type": target_type, "target_id": target_id, "action": action})
        return jsonify({
            "failed_devices": sorted(runtime.failed_devices),
            "failed_links": sorted(runtime.failed_links),
            "degraded_bundles": runtime.degraded_bundles,
            "hsrp_changes": changes,
            "ospf": runtime.ospf.compute(runtime.failed_devices, runtime.failed_links),
            "stp": runtime.stp.compute(runtime.failed_devices, runtime.failed_links, runtime.degraded_bundles),
        })

    @app.route("/api/resilience")
    @login_required
    def api_resilience():
        runtime.resilience_cache = runtime.resilience.analyze()
        return jsonify(runtime.resilience_cache)

    @app.route("/api/lab/reset", methods=["POST"])
    @login_required
    def api_lab_reset():
        err = require_analyst()
        if err:
            return err
        if not verify_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        runtime.reset_chaos()
        seed_database(app, force=True)
        _log_audit(current_user.username, "LAB_RESET", "ALL", "Lab state, failures, and seed data reset")
        runtime.broker.publish("topology_update", {"reason": "reset"})
        return jsonify({"status": "reset", "message": "Lab restored to baseline healthy state."})

    # ------------------------------------------------------------------
    # CLI Commands
    # ------------------------------------------------------------------
    @app.cli.command("init-db")
    def cli_init_db():
        with app.app_context():
            db.create_all()
        print("Database tables created.")

    @app.cli.command("seed")
    def cli_seed():
        seed_database(app, force=True)
        print("Database seeded with enterprise topology, demo user, 200 alerts, and 3 case studies.")

    # Auto-create and seed on first run (skip heavy auto-seed during empty unit tests if needed)
    with app.app_context():
        db.create_all()
        if not app.config.get("TESTING") or os.environ.get("AUTO_SEED_TEST", "1") == "1":
            seed_database(app, force=False)

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
