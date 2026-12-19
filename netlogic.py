"""Pure-logic networking engines: ACL evaluator, HSRP state machine, OSPF model, STP/EtherChannel, SPOF analyzer.

Zero network I/O, zero subprocesses — 100% deterministic Python logic.
"""

from __future__ import annotations

import ipaddress
from collections import deque
from copy import deepcopy
from datetime import datetime, timezone

from network_topology import (
    ACL_DEFINITIONS,
    DEVICES,
    LINKS,
    OSPF_CONFIG,
    ROUTABLE_VLANS,
    USER_VLANS,
    VLANS,
)


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# 1. ACL EVALUATOR
# ---------------------------------------------------------------------------
def _ip_matches_cidr(ip_str: str, rule_net: str) -> bool:
    if rule_net.lower() == "any":
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if "/" in rule_net:
            return ip_obj in ipaddress.ip_network(rule_net, strict=False)
        # Support wildcard mask format: "10.10.40.0 0.0.0.255"
        if " " in rule_net:
            addr, wildcard = rule_net.split()
            mask_int = int(ipaddress.IPv4Address(wildcard)) ^ 0xFFFFFFFF
            net = ipaddress.IPv4Network((addr, str(ipaddress.IPv4Address(mask_int))), strict=False)
            return ip_obj in net
        return ip_obj == ipaddress.ip_address(rule_net)
    except ValueError:
        return False


def _port_matches(dst_port: int | None, port_spec: str | None) -> bool:
    if not port_spec:
        return True
    if dst_port is None:
        return False
    tokens = port_spec.lower().split()
    if tokens[0] == "eq":
        allowed = {int(t) for t in tokens[1:] if t.isdigit()}
        return dst_port in allowed
    if tokens[0] == "range" and len(tokens) >= 3:
        lo, hi = int(tokens[1]), int(tokens[2])
        return lo <= dst_port <= hi
    return False


def _protocol_matches(pkt_proto: str, rule_proto: str) -> bool:
    rp = rule_proto.lower()
    if rp == "ip":
        return True
    return pkt_proto.lower() == rp


class AclEvaluator:
    """Evaluates packets against ordered named extended ACLs with hit counters and step-by-step trace."""

    def __init__(self, acl_defs: dict[str, list[dict]] | None = None):
        source = acl_defs if acl_defs is not None else ACL_DEFINITIONS
        self.acls: dict[str, list[dict]] = {}
        for name, rules in source.items():
            self.acls[name] = []
            for r in rules:
                item = deepcopy(r)
                item.setdefault("hit_count", 0)
                item.setdefault("established", False)
                item.setdefault("log", False)
                self.acls[name].append(item)

    def reset_counters(self) -> None:
        for rules in self.acls.values():
            for r in rules:
                r["hit_count"] = 0

    def get_rules(self, acl_name: str | None = None) -> dict[str, list[dict]]:
        if acl_name:
            return {acl_name: deepcopy(self.acls.get(acl_name, []))}
        return deepcopy(self.acls)

    def evaluate(
        self,
        acl_name: str,
        src_ip: str,
        dst_ip: str,
        protocol: str = "tcp",
        dst_port: int | None = None,
        established: bool = False,
        increment_hit: bool = True,
    ) -> dict:
        """Evaluate a packet against `acl_name` using first-match-wins semantics."""
        rules = self.acls.get(acl_name)
        if not rules:
            return {
                "acl_name": acl_name,
                "action": "deny",
                "matched_seq": None,
                "implicit_deny": True,
                "log": True,
                "hit_count": 0,
                "description": f"ACL '{acl_name}' not found — implicit deny",
                "trace": [f"ACL {acl_name} not found; implicit deny ip any any log applied."],
            }

        trace: list[str] = [
            f"Evaluating {protocol.upper()} {src_ip} -> {dst_ip}"
            + (f":{dst_port}" if dst_port is not None else "")
            + (" [established]" if established else "")
            + f" against ACL {acl_name} (inbound SVI)"
        ]

        for ace in rules:
            proto_ok = _protocol_matches(protocol, ace["protocol"])
            src_ok = _ip_matches_cidr(src_ip, ace["src"])
            dst_ok = _ip_matches_cidr(dst_ip, ace["dst"])
            port_ok = _port_matches(dst_port, ace.get("port_spec"))
            est_ok = True if not ace.get("established") else established

            if proto_ok and src_ok and dst_ok and port_ok and est_ok:
                if increment_hit:
                    ace["hit_count"] += 1
                trace.append(
                    f"Line {ace['seq']}: MATCH -> {ace['action'].upper()} "
                    f"{ace['protocol']} {ace['src']} {ace['dst']}"
                    + (f" {ace['port_spec']}" if ace.get("port_spec") else "")
                    + (" established" if ace.get("established") else "")
                    + (" log" if ace.get("log") else "")
                    + f" ({ace.get('description', '')}) [hits: {ace['hit_count']}]"
                )
                return {
                    "acl_name": acl_name,
                    "action": ace["action"],
                    "matched_seq": ace["seq"],
                    "implicit_deny": False,
                    "log": bool(ace.get("log")),
                    "hit_count": ace["hit_count"],
                    "description": ace.get("description", ""),
                    "trace": trace,
                }
            else:
                reason = []
                if not proto_ok:
                    reason.append(f"proto {protocol}!={ace['protocol']}")
                if not src_ok:
                    reason.append(f"src∉{ace['src']}")
                if not dst_ok:
                    reason.append(f"dst∉{ace['dst']}")
                if not port_ok:
                    reason.append(f"port {dst_port}∉{ace.get('port_spec')}")
                if not est_ok:
                    reason.append("not established")
                trace.append(f"Line {ace['seq']}: skip ({', '.join(reason)})")

        trace.append("Implicit deny ip any any log (end of ACL).")
        return {
            "acl_name": acl_name,
            "action": "deny",
            "matched_seq": None,
            "implicit_deny": True,
            "log": True,
            "hit_count": 0,
            "description": "Implicit deny ip any any log",
            "trace": trace,
        }

    def build_vlan_matrix(self) -> list[dict]:
        """Build a source-VLAN x destination-VLAN permit/deny matrix for UI heatmap."""
        sample_dst_map = {
            10: ("10.10.10.10", "tcp", 445),
            20: ("10.10.20.10", "tcp", 445),
            30: ("10.10.30.10", "tcp", 22),
            40: ("10.10.40.10", "tcp", 80),
            50: ("10.10.50.20", "tcp", 443),
            60: ("10.10.60.5", "tcp", 2000),
            99: ("10.10.99.2", "tcp", 22),
        }
        rows = []
        for sv in ROUTABLE_VLANS:
            cells = []
            for dv in ROUTABLE_VLANS:
                dst_ip, proto, port = sample_dst_map[dv["id"]]
                src_ip = sv["subnet"].replace(".0/24", ".10")
                if sv["id"] == dv["id"]:
                    cells.append({"dst_vlan": dv["id"], "dst_name": dv["name"], "action": "same", "seq": None})
                else:
                    res = self.evaluate(sv["acl_name"], src_ip, dst_ip, proto, port, increment_hit=False)
                    cells.append({
                        "dst_vlan": dv["id"],
                        "dst_name": dv["name"],
                        "action": res["action"],
                        "seq": res["matched_seq"],
                    })
            # Also add Internet cell
            inet_res = self.evaluate(sv["acl_name"], sv["subnet"].replace(".0/24", ".10"), "8.8.8.8", "tcp", 443, increment_hit=False)
            cells.append({"dst_vlan": 0, "dst_name": "INTERNET", "action": inet_res["action"], "seq": inet_res["matched_seq"]})
            rows.append({
                "src_vlan": sv["id"],
                "src_name": sv["name"],
                "acl_name": sv["acl_name"],
                "cells": cells,
            })
        return rows


# ---------------------------------------------------------------------------
# 2. HSRP STATE MACHINE
# ---------------------------------------------------------------------------
VALID_HSRP_STATES = ("Init", "Learn", "Listen", "Speak", "Standby", "Active")


class HsrpStateMachine:
    """Models per-VLAN HSRP v1 groups with priority, preempt, hold timer, and uplink tracking."""

    def __init__(self, hello_sec: int = 1, hold_sec: int = 3, preempt_delay: int = 30, track_decrement: int = 20):
        self.hello_sec = hello_sec
        self.hold_sec = hold_sec
        self.preempt_delay = preempt_delay
        self.track_decrement = track_decrement
        self.events: list[dict] = []
        self.groups: dict[int, dict] = {}
        self.reset()

    def reset(self) -> None:
        self.events = []
        self.groups = {}
        for v in ROUTABLE_VLANS:
            gid = v["hsrp_group"]
            d1_base = 110 if v["hsrp_active"] == "DIST-SW1" else 100
            d2_base = 110 if v["hsrp_active"] == "DIST-SW2" else 100
            self.groups[gid] = {
                "group_id": gid,
                "vlan": v["id"],
                "vlan_name": v["name"],
                "vip": v["gateway"],
                "version": 1,
                "hello_sec": self.hello_sec,
                "hold_sec": self.hold_sec,
                "preempt": True,
                "preempt_delay": self.preempt_delay,
                "members": {
                    "DIST-SW1": {
                        "base_priority": d1_base,
                        "priority": d1_base,
                        "up": True,
                        "uplinks_up": True,
                        "state": "Active" if v["hsrp_active"] == "DIST-SW1" else "Standby",
                    },
                    "DIST-SW2": {
                        "base_priority": d2_base,
                        "priority": d2_base,
                        "up": True,
                        "uplinks_up": True,
                        "state": "Active" if v["hsrp_active"] == "DIST-SW2" else "Standby",
                    },
                },
            }

    def _log(self, gid: int, device_id: str, old_state: str, new_state: str, reason: str) -> dict:
        ev = {
            "group_id": gid,
            "device_id": device_id,
            "old_state": old_state,
            "new_state": new_state,
            "reason": reason,
            "timestamp": _utc_iso(),
        }
        self.events.append(ev)
        return ev

    def _reconcile_group(self, gid: int, reason: str, allow_preempt: bool = True) -> list[dict]:
        grp = self.groups[gid]
        changes: list[dict] = []
        d1 = grp["members"]["DIST-SW1"]
        d2 = grp["members"]["DIST-SW2"]

        for name, m in (("DIST-SW1", d1), ("DIST-SW2", d2)):
            m["priority"] = max(0, m["base_priority"] - (0 if m["uplinks_up"] else self.track_decrement))

        up_members = [n for n, m in (("DIST-SW1", d1), ("DIST-SW2", d2)) if m["up"]]
        old_states = {"DIST-SW1": d1["state"], "DIST-SW2": d2["state"]}

        if len(up_members) == 0:
            d1["state"] = "Init"
            d2["state"] = "Init"
        elif len(up_members) == 1:
            alive = up_members[0]
            dead = "DIST-SW2" if alive == "DIST-SW1" else "DIST-SW1"
            grp["members"][alive]["state"] = "Active"
            grp["members"][dead]["state"] = "Init"
        else:
            # Both up — pick by effective priority, tie-break DIST-SW1 > DIST-SW2 (or keep current active if no preempt)
            if d1["priority"] > d2["priority"]:
                winner, loser = "DIST-SW1", "DIST-SW2"
            elif d2["priority"] > d1["priority"]:
                winner, loser = "DIST-SW2", "DIST-SW1"
            else:
                winner, loser = "DIST-SW1", "DIST-SW2"
            if not allow_preempt and old_states[loser] == "Active" and grp["members"][loser]["up"]:
                winner, loser = loser, winner
            grp["members"][winner]["state"] = "Active"
            grp["members"][loser]["state"] = "Standby"

        for name in ("DIST-SW1", "DIST-SW2"):
            new_s = grp["members"][name]["state"]
            if new_s != old_states[name]:
                changes.append(self._log(gid, name, old_states[name], new_s, reason))
        return changes

    def fail_device(self, device_id: str) -> list[dict]:
        """Fail DIST-SW1 or DIST-SW2 across all HSRP groups."""
        all_changes: list[dict] = []
        for gid, grp in self.groups.items():
            if device_id in grp["members"]:
                grp["members"][device_id]["up"] = False
                all_changes.extend(self._reconcile_group(gid, f"{device_id} failed (hold timer {self.hold_sec}s expired)"))
        return all_changes

    def recover_device(self, device_id: str) -> list[dict]:
        """Recover DIST-SW1 or DIST-SW2 across all HSRP groups (with preempt)."""
        all_changes: list[dict] = []
        for gid, grp in self.groups.items():
            if device_id in grp["members"]:
                grp["members"][device_id]["up"] = True
                all_changes.extend(self._reconcile_group(gid, f"{device_id} recovered (preempt delay {self.preempt_delay}s)", allow_preempt=True))
        return all_changes

    def set_uplink_status(self, device_id: str, up: bool) -> list[dict]:
        """Simulate core uplink tracking failure/recovery (decrements priority by track_decrement)."""
        all_changes: list[dict] = []
        for gid, grp in self.groups.items():
            if device_id in grp["members"]:
                grp["members"][device_id]["uplinks_up"] = up
                reason = (
                    f"{device_id} core uplink recovered (priority restored)"
                    if up
                    else f"{device_id} core uplink down (priority -{self.track_decrement})"
                )
                all_changes.extend(self._reconcile_group(gid, reason, allow_preempt=True))
        return all_changes

    def fail_group(self, group_id: int, device_id: str | None = None) -> list[dict]:
        if group_id not in self.groups:
            return []
        grp = self.groups[group_id]
        target = device_id
        if not target:
            target = next((n for n, m in grp["members"].items() if m["state"] == "Active"), "DIST-SW1")
        grp["members"][target]["up"] = False
        return self._reconcile_group(group_id, f"{target} failed in HSRP group {group_id}")

    def recover_group(self, group_id: int, device_id: str | None = None) -> list[dict]:
        if group_id not in self.groups:
            return []
        grp = self.groups[group_id]
        changes: list[dict] = []
        targets = [device_id] if device_id else list(grp["members"].keys())
        for t in targets:
            if t in grp["members"]:
                grp["members"][t]["up"] = True
        changes.extend(self._reconcile_group(group_id, f"HSRP group {group_id} recovered with preempt", allow_preempt=True))
        return changes

    def get_status(self) -> list[dict]:
        out = []
        for gid in sorted(self.groups.keys()):
            g = self.groups[gid]
            active_dev = next((n for n, m in g["members"].items() if m["state"] == "Active"), "NONE")
            standby_dev = next((n for n, m in g["members"].items() if m["state"] == "Standby"), "NONE")
            out.append({
                "group_id": gid,
                "vlan": g["vlan"],
                "vlan_name": g["vlan_name"],
                "vip": g["vip"],
                "version": g["version"],
                "hello_sec": g["hello_sec"],
                "hold_sec": g["hold_sec"],
                "preempt": g["preempt"],
                "active": active_dev,
                "standby": standby_dev,
                "members": deepcopy(g["members"]),
            })
        return out


# ---------------------------------------------------------------------------
# 3. OSPF MODEL
# ---------------------------------------------------------------------------
class OspfModel:
    """Computes OSPF Area 0 adjacencies (FULL/DOWN) and shortest paths after failures."""

    ROUTED_NODES = ("CORE-R1", "CORE-R2", "DIST-SW1", "DIST-SW2")

    def __init__(self):
        self.router_ids = OSPF_CONFIG["router_ids"]

    def compute(self, failed_devices: set[str] | None = None, failed_links: set[str] | None = None) -> dict:
        failed_devices = failed_devices or set()
        failed_links = failed_links or set()

        routed_links = [
            l for l in LINKS
            if l["type"] == "routed" and l["source"] in self.ROUTED_NODES and l["target"] in self.ROUTED_NODES
        ]

        neighbors = []
        adj: dict[str, list[tuple[str, int]]] = {n: [] for n in self.ROUTED_NODES}

        for l in routed_links:
            src, dst = l["source"], l["target"]
            is_up = (l["id"] not in failed_links) and (src not in failed_devices) and (dst not in failed_devices)
            state = "FULL" if is_up else "DOWN"
            neighbors.append({
                "link_id": l["id"],
                "local": src,
                "local_id": self.router_ids[src],
                "neighbor": dst,
                "neighbor_id": self.router_ids[dst],
                "subnet": l["subnet"],
                "cost": l["cost"],
                "area": 0,
                "auth": "MD5",
                "state": state,
            })
            if is_up:
                adj[src].append((dst, l["cost"]))
                adj[dst].append((src, l["cost"]))

        # Compute Dijkstra shortest paths from DIST-SW1 to CORE-R1/CORE-R2 loopbacks & default route
        routes = []
        for origin in self.ROUTED_NODES:
            if origin in failed_devices:
                continue
            dist = {origin: 0}
            next_hop = {origin: "self"}
            visited = set()
            while len(visited) < len(dist):
                current = min((n for n in dist if n not in visited), key=lambda n: dist[n], default=None)
                if current is None:
                    break
                visited.add(current)
                for nbr, cost in adj[current]:
                    nd = dist[current] + cost
                    if nbr not in dist or nd < dist[nbr]:
                        dist[nbr] = nd
                        next_hop[nbr] = nbr if current == origin else next_hop[current]
            for dest, d_cost in sorted(dist.items()):
                if dest != origin:
                    routes.append({
                        "origin": origin,
                        "prefix": f"{self.router_ids[dest]}/32",
                        "dest_device": dest,
                        "next_hop": next_hop[dest],
                        "cost": d_cost,
                        "protocol": "O (OSPF Area 0)",
                    })

        # Default route (0.0.0.0/0) originated by CORE-R1 (metric 10) and CORE-R2 (metric 20)
        for origin in ("DIST-SW1", "DIST-SW2"):
            if origin in failed_devices:
                continue
            best_def = None
            for orig in OSPF_CONFIG["default_route_originators"]:
                cand = orig["device"]
                if cand in failed_devices:
                    continue
                # Find cost from origin to cand
                q = deque([(origin, 0, None)])
                best_to = None
                seen: dict[str, int] = {}
                while q:
                    cur, c, nh = q.popleft()
                    if cur == cand:
                        if best_to is None or c < best_to[0]:
                            best_to = (c, nh or cand)
                        continue
                    for nbr, lc in adj[cur]:
                        nc = c + lc
                        if nbr not in seen or nc < seen[nbr]:
                            seen[nbr] = nc
                            q.append((nbr, nc, nh or nbr))
                if best_to is not None:
                    total_cost = best_to[0] + orig["metric"]
                    if best_def is None or total_cost < best_def["cost"]:
                        best_def = {
                            "origin": origin,
                            "prefix": "0.0.0.0/0",
                            "dest_device": cand,
                            "next_hop": best_to[1],
                            "cost": total_cost,
                            "protocol": "O*E2 (Default)",
                        }
            if best_def:
                routes.append(best_def)

        up_count = sum(1 for n in neighbors if n["state"] == "FULL")
        return {
            "neighbors": neighbors,
            "routes": routes,
            "up": up_count,
            "total": len(neighbors),
        }


# ---------------------------------------------------------------------------
# 4. STP & ETHERCHANNEL MODEL
# ---------------------------------------------------------------------------
class StpEtherChannelModel:
    """Computes Rapid-PVST roots, blocked bundles, and LACP EtherChannel status."""

    def compute(
        self,
        failed_devices: set[str] | None = None,
        failed_links: set[str] | None = None,
        degraded_bundles: dict[str, int] | None = None,
    ) -> dict:
        failed_devices = failed_devices or set()
        failed_links = failed_links or set()
        degraded_bundles = degraded_bundles or {}  # link_id -> failed member count

        bundles = []
        bundle_links = [l for l in LINKS if l.get("bundle")]
        for l in bundle_links:
            members_total = l.get("members", 2)
            failed_m = degraded_bundles.get(l["id"], 0)
            if (l["id"] in failed_links) or (l["source"] in failed_devices) or (l["target"] in failed_devices) or failed_m >= members_total:
                status = "DOWN"
                members_up = 0
            elif failed_m > 0:
                status = "DEGRADED"
                members_up = members_total - failed_m
            else:
                status = "UP"
                members_up = members_total
            bundles.append({
                "link_id": l["id"],
                "bundle": l["bundle"],
                "source": l["source"],
                "target": l["target"],
                "protocol": "LACP (active)",
                "members_up": members_up,
                "members_total": members_total,
                "status": status,
            })

        stp_vlans = []
        for v in VLANS:
            prim = v["stp_root_primary"]
            sec = v["stp_root_secondary"]
            if prim not in failed_devices:
                active_root = prim
                blocked_on = sec
            elif sec not in failed_devices:
                active_root = sec
                blocked_on = "NONE"
            else:
                active_root = "NONE"
                blocked_on = "NONE"
            stp_vlans.append({
                "vlan": v["id"],
                "name": v["name"],
                "root_primary": prim,
                "root_secondary": sec,
                "active_root": active_root,
                "blocked_bundle": f"Alt path via {blocked_on}" if blocked_on != "NONE" else "None (single path)",
            })

        up_bundles = sum(1 for b in bundles if b["status"] == "UP")
        degraded_count = sum(1 for b in bundles if b["status"] == "DEGRADED")
        return {
            "bundles": bundles,
            "stp": stp_vlans,
            "up": up_bundles,
            "degraded": degraded_count,
            "total": len(bundles),
        }


# ---------------------------------------------------------------------------
# 5. SPOF & RESILIENCE ANALYZER
# ---------------------------------------------------------------------------
class ResilienceAnalyzer:
    """Graph-based SPOF analyzer proving dual-homed enterprise resilience."""

    @staticmethod
    def _build_adj(failed_devices: set[str], failed_links: set[str]) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = {d["id"]: set() for d in DEVICES if d["id"] not in failed_devices}
        for l in LINKS:
            if l["id"] in failed_links or l["type"] == "span":
                continue
            s, t = l["source"], l["target"]
            if s in failed_devices or t in failed_devices:
                continue
            adj.setdefault(s, set()).add(t)
            adj.setdefault(t, set()).add(s)
        return adj

    @staticmethod
    def _reachable(adj: dict[str, set[str]], start: str, target: str) -> bool:
        if start not in adj or target not in adj:
            return False
        seen = {start}
        q = deque([start])
        while q:
            cur = q.popleft()
            if cur == target:
                return True
            for nbr in adj.get(cur, ()):
                if nbr not in seen:
                    seen.add(nbr)
                    q.append(nbr)
        return False

    def analyze(self) -> dict:
        """Remove each redundant infrastructure node and link inside the enterprise boundary one at a time.

        Access switches directly attach leaf end-hosts, so SPOF checks test the redundant transit core
        (CORE-R1, CORE-R2, IPS-1, IPS-2, DIST-SW1, DIST-SW2) and all transit links connecting access switches
        to the server farm (SRV-SW) and the Internet (ISP-R).
        """
        transit_nodes = ["IPS-1", "IPS-2", "CORE-R1", "CORE-R2", "DIST-SW1", "DIST-SW2"]
        access_switches = ["ACC-SW1", "ACC-SW2", "ACC-SW3"]
        transit_links = [
            l for l in LINKS
            if l["type"] in ("routed", "trunk", "inline")
            and l["source"] in set(transit_nodes + access_switches + ["SRV-SW", "ISP-R"])
            and l["target"] in set(transit_nodes + access_switches + ["SRV-SW", "ISP-R"])
        ]

        spofs: list[dict] = []
        checks = 0
        passed = 0

        # Check removing each transit node
        for node in transit_nodes:
            adj = self._build_adj({node}, set())
            ok = True
            for acc in access_switches:
                checks += 1
                if self._reachable(adj, acc, "SRV-SW") and self._reachable(adj, acc, "ISP-R"):
                    passed += 1
                else:
                    ok = False
            if not ok:
                spofs.append({"kind": "device", "id": node, "impact": "Breaks reachability from access VLANs to servers or Internet"})

        # Check removing each transit link
        for l in transit_links:
            adj = self._build_adj(set(), {l["id"]})
            ok = True
            for acc in access_switches:
                checks += 1
                if self._reachable(adj, acc, "SRV-SW") and self._reachable(adj, acc, "ISP-R"):
                    passed += 1
                else:
                    ok = False
            if not ok:
                spofs.append({"kind": "link", "id": l["id"], "impact": f"Breaks redundant path {l['source']} <-> {l['target']}"})

        score = round((passed / checks) * 100, 1) if checks else 100.0
        return {
            "score": score,
            "spof_count": len(spofs),
            "spofs": spofs,
            "checks_total": checks,
            "checks_passed": passed,
            "tested_nodes": transit_nodes,
            "tested_links": len(transit_links),
            "excluded_note": "ISP-R and external cloud sit outside the enterprise boundary and are excluded from SPOF analysis.",
        }
