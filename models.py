"""SQLAlchemy database models for the IDS-IPS Threat Detection Lab."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime for SQLite compatibility."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="analyst")  # analyst | viewer
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_analyst(self) -> bool:
        return self.role == "analyst"


class Device(db.Model):
    __tablename__ = "devices"

    id = db.Column(db.String(32), primary_key=True)
    hostname = db.Column(db.String(64), nullable=False, unique=True)
    layer = db.Column(db.String(32), nullable=False, index=True)
    device_type = db.Column(db.String(32), nullable=False)
    model = db.Column(db.String(64), nullable=False)
    role = db.Column(db.String(128), nullable=False)
    mgmt_ip = db.Column(db.String(45), nullable=True)
    loopback_ip = db.Column(db.String(45), nullable=True)
    status = db.Column(db.String(24), nullable=False, default="UP")  # UP | DEGRADED | DOWN
    ssh_only = db.Column(db.Boolean, default=True, nullable=False)
    telnet_disabled = db.Column(db.Boolean, default=True, nullable=False)
    metadata_json = db.Column(db.Text, default="{}", nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "layer": self.layer,
            "device_type": self.device_type,
            "model": self.model,
            "role": self.role,
            "mgmt_ip": self.mgmt_ip,
            "loopback_ip": self.loopback_ip,
            "status": self.status,
            "ssh_only": self.ssh_only,
            "telnet_disabled": self.telnet_disabled,
            "metadata": json.loads(self.metadata_json or "{}"),
        }


class Link(db.Model):
    __tablename__ = "links"

    id = db.Column(db.String(64), primary_key=True)
    source_id = db.Column(db.String(32), db.ForeignKey("devices.id"), nullable=False, index=True)
    target_id = db.Column(db.String(32), db.ForeignKey("devices.id"), nullable=False, index=True)
    source_port = db.Column(db.String(32), nullable=False)
    target_port = db.Column(db.String(32), nullable=False)
    link_type = db.Column(db.String(32), nullable=False)  # routed | trunk | access | span | inline | wan
    bundle_id = db.Column(db.String(32), nullable=True)
    subnet = db.Column(db.String(32), nullable=True)
    cost = db.Column(db.Integer, default=10, nullable=False)
    status = db.Column(db.String(24), nullable=False, default="UP")  # UP | DEGRADED | DOWN


class Vlan(db.Model):
    __tablename__ = "vlans"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), nullable=False)
    subnet = db.Column(db.String(32), nullable=False)
    gateway = db.Column(db.String(45), nullable=True)
    dist1_ip = db.Column(db.String(45), nullable=True)
    dist2_ip = db.Column(db.String(45), nullable=True)
    hsrp_active = db.Column(db.String(32), nullable=True)
    hsrp_standby = db.Column(db.String(32), nullable=True)
    stp_root_primary = db.Column(db.String(32), nullable=True)
    stp_root_secondary = db.Column(db.String(32), nullable=True)
    acl_name = db.Column(db.String(32), nullable=True)


class AclRule(db.Model):
    __tablename__ = "acl_rules"

    id = db.Column(db.Integer, primary_key=True)
    acl_name = db.Column(db.String(32), nullable=False, index=True)
    seq = db.Column(db.Integer, nullable=False)
    action = db.Column(db.String(16), nullable=False)  # permit | deny
    protocol = db.Column(db.String(16), nullable=False)
    src = db.Column(db.String(64), nullable=False)
    dst = db.Column(db.String(64), nullable=False)
    port_spec = db.Column(db.String(64), nullable=True)
    established = db.Column(db.Boolean, default=False, nullable=False)
    log = db.Column(db.Boolean, default=False, nullable=False)
    description = db.Column(db.String(160), nullable=True)
    hit_count = db.Column(db.Integer, default=0, nullable=False)


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.String(24), nullable=False, index=True)
    type = db.Column(db.String(48), nullable=False, index=True)
    title = db.Column(db.String(128), nullable=False)
    severity = db.Column(db.String(16), nullable=False, index=True)  # CRITICAL | HIGH | MEDIUM | LOW
    confidence = db.Column(db.Integer, nullable=False, default=85)
    status = db.Column(db.String(24), nullable=False, default="NEW", index=True)  # NEW | BLOCKED | DETECTED | ACKNOWLEDGED | RESOLVED
    action = db.Column(db.String(24), nullable=False, default="DETECTED")  # BLOCKED | DETECTED | WHITELISTED | ACL_BLOCKED
    src_ip = db.Column(db.String(45), nullable=False, index=True)
    dst_ip = db.Column(db.String(45), nullable=False, index=True)
    vlan = db.Column(db.Integer, nullable=True, index=True)
    sensor = db.Column(db.String(32), nullable=False, index=True)
    mitre_ids = db.Column(db.String(128), nullable=False)
    explanation = db.Column(db.Text, nullable=False)
    evidence_json = db.Column(db.Text, nullable=False, default="{}")
    source = db.Column(db.String(24), nullable=False, default="live", index=True)  # seed | live | sim | case
    simulation_run_id = db.Column(db.Integer, db.ForeignKey("simulation_runs.id"), nullable=True)
    mttd_ms = db.Column(db.Integer, nullable=True)
    mttb_ms = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    def to_dict(self) -> dict:
        try:
            evidence = json.loads(self.evidence_json or "{}")
        except json.JSONDecodeError:
            evidence = {}
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "type": self.type,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "status": self.status,
            "action": self.action,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "vlan": self.vlan,
            "sensor": self.sensor,
            "mitre_ids": [m.strip() for m in self.mitre_ids.split(",") if m.strip()],
            "explanation": self.explanation,
            "evidence": evidence,
            "source": self.source,
            "simulation_run_id": self.simulation_run_id,
            "mttd_ms": self.mttd_ms,
            "mttb_ms": self.mttb_ms,
            "created_at": self.created_at.isoformat() + "Z",
            "updated_at": self.updated_at.isoformat() + "Z",
        }


class BlockedIP(db.Model):
    __tablename__ = "blocked_ips"

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), nullable=False, unique=True, index=True)
    reason = db.Column(db.String(256), nullable=False)
    rule_id = db.Column(db.String(24), nullable=False, default="MANUAL")
    sensor = db.Column(db.String(32), nullable=False, default="IPS-1")
    blocked_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=True)
    dropped_count = db.Column(db.Integer, default=0, nullable=False)
    active = db.Column(db.Boolean, default=True, nullable=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ip": self.ip,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "sensor": self.sensor,
            "blocked_at": self.blocked_at.isoformat() + "Z",
            "expires_at": self.expires_at.isoformat() + "Z" if self.expires_at else None,
            "dropped_count": self.dropped_count,
            "active": self.active,
        }


class TrafficSample(db.Model):
    __tablename__ = "traffic_samples"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    vlan = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(16), nullable=False)
    packets = db.Column(db.Integer, nullable=False, default=1)
    bytes = db.Column(db.Integer, nullable=False, default=64)
    is_attack = db.Column(db.Boolean, default=False, nullable=False)


class SimulationRun(db.Model):
    __tablename__ = "simulation_runs"

    id = db.Column(db.Integer, primary_key=True)
    mode = db.Column(db.String(8), nullable=False, default="IPS")  # IDS | IPS
    seed = db.Column(db.Integer, nullable=True)
    status = db.Column(db.String(24), nullable=False, default="RUNNING")  # RUNNING | COMPLETED | FAILED
    total_attacks = db.Column(db.Integer, nullable=False, default=50)
    completed_attacks = db.Column(db.Integer, nullable=False, default=0)
    detected_count = db.Column(db.Integer, nullable=False, default=0)
    blocked_count = db.Column(db.Integer, nullable=False, default=0)
    mttd_ms = db.Column(db.Float, nullable=True)
    mttb_ms = db.Column(db.Float, nullable=True)
    breakdown_json = db.Column(db.Text, nullable=False, default="{}")
    started_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    finished_at = db.Column(db.DateTime, nullable=True)

    def to_dict(self) -> dict:
        try:
            breakdown = json.loads(self.breakdown_json or "{}")
        except json.JSONDecodeError:
            breakdown = {}
        return {
            "id": self.id,
            "mode": self.mode,
            "seed": self.seed,
            "status": self.status,
            "total_attacks": self.total_attacks,
            "completed_attacks": self.completed_attacks,
            "detected_count": self.detected_count,
            "blocked_count": self.blocked_count,
            "mttd_ms": round(self.mttd_ms, 1) if self.mttd_ms is not None else None,
            "mttb_ms": round(self.mttb_ms, 1) if self.mttb_ms is not None else None,
            "breakdown": breakdown,
            "started_at": self.started_at.isoformat() + "Z",
            "finished_at": self.finished_at.isoformat() + "Z" if self.finished_at else None,
        }


class CaseStudy(db.Model):
    __tablename__ = "case_studies"

    id = db.Column(db.String(32), primary_key=True)
    title = db.Column(db.String(128), nullable=False)
    summary = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(16), nullable=False)
    mitre_ids = db.Column(db.String(128), nullable=False)
    attacker_ip = db.Column(db.String(45), nullable=False)
    target_ip = db.Column(db.String(45), nullable=False)
    attack_path_json = db.Column(db.Text, nullable=False, default="[]")
    steps_json = db.Column(db.Text, nullable=False, default="[]")
    lesson = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity,
            "mitre_ids": [m.strip() for m in self.mitre_ids.split(",") if m.strip()],
            "attacker_ip": self.attacker_ip,
            "target_ip": self.target_ip,
            "attack_path": json.loads(self.attack_path_json or "[]"),
            "steps": json.loads(self.steps_json or "[]"),
            "lesson": self.lesson,
        }


class HsrpEvent(db.Model):
    __tablename__ = "hsrp_events"

    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, nullable=False, index=True)
    device_id = db.Column(db.String(32), nullable=False)
    old_state = db.Column(db.String(16), nullable=False)
    new_state = db.Column(db.String(16), nullable=False)
    reason = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "group_id": self.group_id,
            "device_id": self.device_id,
            "old_state": self.old_state,
            "new_state": self.new_state,
            "reason": self.reason,
            "created_at": self.created_at.isoformat() + "Z",
        }


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(64), nullable=False, index=True)
    action = db.Column(db.String(64), nullable=False, index=True)
    target = db.Column(db.String(128), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "details": self.details,
            "created_at": self.created_at.isoformat() + "Z",
        }
