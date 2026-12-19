"""Safety source scan ensuring zero forbidden imports or real network/firewall calls."""

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP_FILES = [
    "app.py",
    "config.py",
    "models.py",
    "detection_engine.py",
    "network_topology.py",
    "netlogic.py",
    "simulator.py",
    "exports.py",
]
FORBIDDEN_IMPORTS = {"socket", "subprocess", "scapy", "iptables"}


def test_no_forbidden_imports_in_app_code():
    for fname in APP_FILES:
        path = ROOT / fname
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=fname)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in FORBIDDEN_IMPORTS, f"Forbidden import '{top}' in {fname}"
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".")[0]
                    assert top not in FORBIDDEN_IMPORTS, f"Forbidden import '{top}' in {fname}"
        assert "os.system(" not in source, f"Forbidden os.system call in {fname}"
