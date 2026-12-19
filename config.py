"""Configuration classes, detection thresholds, and feature flags."""

from __future__ import annotations

import os
from datetime import timedelta


class BaseConfig:
    """Base application configuration."""

    APP_NAME = "IDS-IPS Threat Detection Lab"
    APP_SUBTITLE = "Enterprise Secure Network"
    BANNER_TEXT = "Lab Simulation Only - No Real Network Blocking"

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-idsips-lab-change-in-production-9f8e7d6c")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(os.path.abspath(os.path.dirname(__file__)), 'instance', 'idsips_lab.db')}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    REMEMBER_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # Demo Auth (seeded on first boot)
    DEMO_USERNAME = os.environ.get("DEMO_USERNAME", "demo")
    DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "demo1234")
    DEMO_ROLE = "analyst"

    # Login Rate Limiting (per IP)
    LOGIN_MAX_ATTEMPTS = 10
    LOGIN_WINDOW_SECONDS = 300

    # Global IDS/IPS Default Mode: "IDS" or "IPS"
    DEFAULT_SENSOR_MODE = "IPS"

    # IPS Responder settings
    AUTO_BLOCK_SEVERITIES = ("CRITICAL", "HIGH")
    BLOCK_TTL_SECONDS = 15 * 60  # 15 simulated minutes
    ALERT_COOLDOWN_SECONDS = 30

    # Whitelisted infrastructure IPs (never auto-blocked)
    WHITELIST_IPS = frozenset(
        {
            # HSRP Virtual Gateways
            "10.10.10.1", "10.10.20.1", "10.10.30.1", "10.10.40.1",
            "10.10.50.1", "10.10.60.1", "10.10.99.1",
            # Distribution SVIs & Management
            "10.10.10.2", "10.10.10.3", "10.10.20.2", "10.10.20.3",
            "10.10.30.2", "10.10.30.3", "10.10.40.2", "10.10.40.3",
            "10.10.50.2", "10.10.50.3", "10.10.60.2", "10.10.60.3",
            "10.10.99.2", "10.10.99.3",
            # Access & Infra Management IPs
            "10.10.99.11", "10.10.99.12", "10.10.99.13", "10.10.99.14",
            "10.10.99.20", "10.10.99.50", "10.10.99.51", "10.10.99.52",
            "10.10.99.100",
            # Loopbacks
            "10.255.0.1", "10.255.0.2", "10.255.0.11", "10.255.0.12",
            # Servers & VoIP GW
            "10.10.50.10", "10.10.50.11", "10.10.50.20", "10.10.50.30",
            "10.10.50.40", "10.10.50.50", "10.10.60.5",
        }
    )

    # Detection Rule Thresholds
    RULE_THRESHOLDS = {
        "PORT_SCAN": {
            "distinct_ports": 8,
            "distinct_hosts": 5,
            "window_seconds": 30,
        },
        "BRUTE_FORCE": {
            "failed_auths": 5,
            "acl_denies_ssh": 5,
            "window_seconds": 60,
        },
        "SQL_INJECTION": {
            "min_score": 1,
        },
        "DDOS": {
            "packets_threshold": 200,
            "min_distinct_sources": 3,
            "window_seconds": 15,
            "single_source_pps": 150,
        },
        "DNS_TUNNELING": {
            "min_label_length": 30,
            "min_entropy": 3.5,
            "txt_null_rate": 5,
            "unique_subdomains": 6,
            "window_seconds": 60,
        },
        "VLAN_HOPPING": {
            "min_events": 1,
        },
    }

    # Feature Flags
    ENABLE_BACKGROUND_SIM = True
    SSE_HEARTBEAT_SECONDS = 15


class DevelopmentConfig(BaseConfig):
    DEBUG = False


class TestingConfig(BaseConfig):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    ENABLE_BACKGROUND_SIM = False
    LOGIN_MAX_ATTEMPTS = 1000
    SESSION_COOKIE_SECURE = False


class ProductionConfig(BaseConfig):
    DEBUG = False
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
