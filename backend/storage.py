"""
NetShield Sim - JSON File Storage Layer (No Database)
Thread-safe, validated JSON persistence for topologies, simulation sessions,
packet logs, attack events, defense alerts, firewall rules, and event logs.
"""

from __future__ import annotations

import html
import json
import math
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9 _\-().]{1,64}$")
VALID_NODE_TYPES = {"pc", "router", "server"}
VALID_FIREWALL_ACTIONS = {"block", "rate-limit", "allow", "DROP (Block)"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def sanitize_text(value: Any, max_length: int = 300) -> str:
    """Strips control characters and escapes HTML to guard against XSS."""
    if value is None:
        return ""
    text = str(value).strip()
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    if len(text) > max_length:
        text = text[:max_length]
    return html.escape(text, quote=True)


def validate_ipv4(ip: Any) -> Tuple[bool, Optional[str]]:
    if not isinstance(ip, str):
        return False, "IP address must be a string."
    trimmed = ip.strip()
    if not IPV4_RE.match(trimmed):
        return False, f"Invalid IPv4 format: '{trimmed}'."
    for octet in trimmed.split("."):
        num = int(octet)
        if num < 0 or num > 255:
            return False, f"IPv4 octet out of range (0-255): '{trimmed}'."
    return True, None


def _is_finite_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def validate_topology(data: Any) -> Tuple[bool, Optional[str]]:
    """Validates topology payload against schema and referential rules."""
    if not isinstance(data, dict):
        return False, "Topology must be a JSON object."

    nodes = data.get("nodes")
    links = data.get("links")
    if not isinstance(nodes, list):
        return False, "Topology must contain a 'nodes' array."
    if not isinstance(links, list):
        return False, "Topology must contain a 'links' array."

    node_ids = set()
    for i, node in enumerate(nodes):
        if not isinstance(node, dict):
            return False, f"Node #{i + 1} must be an object."
        node_id = node.get("id")
        if not isinstance(node_id, str) or not node_id.strip():
            return False, f"Node #{i + 1} has a missing or invalid 'id'."
        if node_id in node_ids:
            return False, f"Duplicate node ID detected: '{node_id}'."
        node_ids.add(node_id)

        node_type = node.get("type")
        if node_type not in VALID_NODE_TYPES:
            return False, f"Node '{node_id}' has invalid type '{node_type}'."

        ip = node.get("ip")
        if ip:
            ok, err = validate_ipv4(ip)
            if not ok:
                return False, f"Node '{node_id}': {err}"

        x, y = node.get("x"), node.get("y")
        if not _is_finite_number(x) or not _is_finite_number(y):
            return False, f"Node '{node_id}' must have numeric coordinates (x, y)."

    link_ids = set()
    for i, link in enumerate(links):
        if not isinstance(link, dict):
            return False, f"Link #{i + 1} must be an object."
        link_id = link.get("id")
        if not isinstance(link_id, str) or not link_id.strip():
            return False, f"Link #{i + 1} has a missing or invalid 'id'."
        if link_id in link_ids:
            return False, f"Duplicate link ID detected: '{link_id}'."
        link_ids.add(link_id)

        src = link.get("source")
        dst = link.get("target")
        if src not in node_ids:
            return False, f"Link '{link_id}' references unknown source node '{src}'."
        if dst not in node_ids:
            return False, f"Link '{link_id}' references unknown target node '{dst}'."
        if src == dst:
            return False, f"Link '{link_id}' cannot connect a node to itself."

        cost = link.get("cost")
        if cost is not None and not _is_finite_number(cost):
            return False, f"Link '{link_id}' must have a numeric 'cost'."

        bandwidth = link.get("bandwidth")
        if bandwidth is not None and not _is_finite_number(bandwidth):
            return False, f"Link '{link_id}' must have a numeric 'bandwidth'."

    return True, None


class JSONStore:
    """Thread-safe JSON file repository for NetShield Sim state and logs."""

    COLLECTIONS = {
        "topologies": {},
        "sessions": [],
        "packet_logs": [],
        "attacks": [],
        "alerts": [],
        "firewall_rules": [],
        "event_logs": [],
    }

    def __init__(self, store_dir: str | Path):
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._ensure_files()

    def _file_path(self, name: str) -> Path:
        return self.store_dir / f"{name}.json"

    def _ensure_files(self) -> None:
        with self._lock:
            for name, default_value in self.COLLECTIONS.items():
                path = self._file_path(name)
                if not path.exists():
                    self._write_raw(path, default_value)

    def _write_raw(self, path: Path, payload: Any) -> None:
        tmp_path = path.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)

    def read(self, collection: str) -> Any:
        if collection not in self.COLLECTIONS:
            raise ValueError(f"Unknown collection: {collection}")
        with self._lock:
            path = self._file_path(collection)
            if not path.exists():
                default = self.COLLECTIONS[collection]
                return {} if isinstance(default, dict) else []
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    return json.load(fh)
            except (json.JSONDecodeError, OSError):
                default = self.COLLECTIONS[collection]
                return {} if isinstance(default, dict) else []

    def write(self, collection: str, payload: Any) -> None:
        if collection not in self.COLLECTIONS:
            raise ValueError(f"Unknown collection: {collection}")
        with self._lock:
            self._write_raw(self._file_path(collection), payload)

    # ---- Topologies ----
    def list_topologies(self) -> List[Dict[str, Any]]:
        data = self.read("topologies")
        result = []
        for topo_id, entry in data.items():
            topo = entry.get("topology", {})
            result.append({
                "id": topo_id,
                "name": entry.get("name", topo_id),
                "description": entry.get("description", ""),
                "savedAt": entry.get("savedAt"),
                "updatedAt": entry.get("updatedAt"),
                "nodeCount": len(topo.get("nodes", [])),
                "linkCount": len(topo.get("links", [])),
            })
        result.sort(key=lambda item: item.get("updatedAt") or "", reverse=True)
        return result

    def save_topology(self, name: str, topology: Dict[str, Any], description: str = "", topo_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            data = self.read("topologies")
            clean_name = name.strip() if isinstance(name, str) and name.strip() else "Untitled Network"
            clean_name = clean_name[:64]
            key = topo_id or clean_name
            now = utc_now_iso()
            existing = data.get(key)
            entry = {
                "id": key,
                "name": clean_name,
                "description": sanitize_text(description, 240),
                "savedAt": existing.get("savedAt", now) if existing else now,
                "updatedAt": now,
                "nodeCount": len(topology.get("nodes", [])),
                "linkCount": len(topology.get("links", [])),
                "topology": {
                    "name": clean_name,
                    "nodes": topology.get("nodes", []),
                    "links": topology.get("links", []),
                    "firewallRules": topology.get("firewallRules", []),
                },
            }
            data[key] = entry
            self.write("topologies", data)
            return entry

    def get_topology(self, topo_id: str) -> Optional[Dict[str, Any]]:
        data = self.read("topologies")
        return data.get(topo_id)

    def delete_topology(self, topo_id: str) -> bool:
        with self._lock:
            data = self.read("topologies")
            if topo_id in data:
                del data[topo_id]
                self.write("topologies", data)
                return True
            return False

    # ---- Simulation Sessions ----
    def create_session(self, topology_name: str = "Office Network", settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self._lock:
            sessions = self.read("sessions")
            session = {
                "session_id": generate_id("sess"),
                "topology_name": topology_name.strip()[:64] if topology_name else "Office Network",
                "status": "Active",
                "started_at": utc_now_iso(),
                "ended_at": None,
                "settings": settings or {},
            }
            sessions.insert(0, session)
            self.write("sessions", sessions[:100])
            return session

    def list_sessions(self) -> List[Dict[str, Any]]:
        return self.read("sessions")

    def update_session(self, session_id: str, status: Optional[str] = None, settings: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            sessions = self.read("sessions")
            for sess in sessions:
                if sess.get("session_id") == session_id:
                    if status in {"Active", "Paused", "Ended"}:
                        sess["status"] = status
                        if status == "Ended":
                            sess["ended_at"] = utc_now_iso()
                    if isinstance(settings, dict):
                        sess["settings"].update(settings)
                    self.write("sessions", sessions)
                    return sess
            return None

    # ---- Packet Logs ----
    def append_packet_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            logs = self.read("packet_logs")
            record = {
                "packet_id": entry.get("packet_id") or generate_id("pkt"),
                "session_id": entry.get("session_id"),
                "source_node_id": entry.get("source_node_id"),
                "target_node_id": entry.get("target_node_id"),
                "route": entry.get("route", []),
                "total_cost": entry.get("total_cost"),
                "hops": entry.get("hops"),
                "delivery_status": entry.get("delivery_status", "routed"),
                "timestamp": utc_now_iso(),
                "metadata": entry.get("metadata", {}),
            }
            logs.insert(0, record)
            self.write("packet_logs", logs[:500])
            return record

    def list_packet_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.read("packet_logs")[:limit]

    # ---- Attack Events ----
    def record_attack(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            attacks = self.read("attacks")
            record = {
                "attack_id": entry.get("attack_id") or generate_id("atk"),
                "session_id": entry.get("session_id"),
                "source_node_id": entry.get("source_node_id"),
                "target_node_id": entry.get("target_node_id"),
                "attack_type": entry.get("attack_type", "flood"),
                "intensity": entry.get("intensity", "medium"),
                "status": entry.get("status", "active"),
                "metrics": entry.get("metrics", {}),
                "started_at": utc_now_iso(),
                "ended_at": None,
            }
            attacks.insert(0, record)
            self.write("attacks", attacks[:200])
            return record

    def update_attack(self, attack_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            attacks = self.read("attacks")
            for atk in attacks:
                if atk.get("attack_id") == attack_id:
                    atk.update(updates)
                    self.write("attacks", attacks)
                    return atk
            return None

    def list_attacks(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.read("attacks")[:limit]

    # ---- Defense Alerts ----
    def add_alert(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            alerts = self.read("alerts")
            record = {
                "alert_id": entry.get("alert_id") or generate_id("alert"),
                "session_id": entry.get("session_id"),
                "attack_id": entry.get("attack_id"),
                "affected_node": entry.get("affected_node"),
                "type": entry.get("type", "flood"),
                "severity": entry.get("severity", "warning"),
                "message": entry.get("message", ""),
                "mitigated": bool(entry.get("mitigated", False)),
                "mitigation_text": entry.get("mitigation_text", ""),
                "timestamp": utc_now_iso(),
            }
            alerts.insert(0, record)
            self.write("alerts", alerts[:200])
            return record

    def update_alert(self, alert_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            alerts = self.read("alerts")
            for alert in alerts:
                if alert.get("alert_id") == alert_id:
                    alert.update(updates)
                    self.write("alerts", alerts)
                    return alert
            return None

    def list_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.read("alerts")[:limit]

    # ---- Firewall Rules ----
    def add_firewall_rule(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            rules = self.read("firewall_rules")
            action = entry.get("action", "block")
            if action not in VALID_FIREWALL_ACTIONS:
                action = "block"
            record = {
                "rule_id": entry.get("rule_id") or generate_id("rule"),
                "topology_id": entry.get("topology_id"),
                "session_id": entry.get("session_id"),
                "creator": entry.get("creator", "auto-defense"),
                "target_node_id": entry.get("target_node_id"),
                "target_label": entry.get("target_label", ""),
                "target_ip": entry.get("target_ip", ""),
                "action": action,
                "enabled": bool(entry.get("enabled", True)),
                "priority": int(entry.get("priority", 100)),
                "expiry": entry.get("expiry"),
                "reason": entry.get("reason", "Firewall rule"),
                "created_at": utc_now_iso(),
            }
            rules.insert(0, record)
            self.write("firewall_rules", rules[:200])
            return record

    def update_firewall_rule(self, rule_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            rules = self.read("firewall_rules")
            for rule in rules:
                if rule.get("rule_id") == rule_id:
                    if "enabled" in updates:
                        rule["enabled"] = bool(updates["enabled"])
                    if "action" in updates and updates["action"] in VALID_FIREWALL_ACTIONS:
                        rule["action"] = updates["action"]
                    if "priority" in updates:
                        rule["priority"] = int(updates["priority"])
                    if "expiry" in updates:
                        rule["expiry"] = updates["expiry"]
                    self.write("firewall_rules", rules)
                    return rule
            return None

    def delete_firewall_rule(self, rule_id: str) -> bool:
        with self._lock:
            rules = self.read("firewall_rules")
            new_rules = [r for r in rules if r.get("rule_id") != rule_id]
            if len(new_rules) != len(rules):
                self.write("firewall_rules", new_rules)
                return True
            return False

    def list_firewall_rules(self) -> List[Dict[str, Any]]:
        return self.read("firewall_rules")

    # ---- System Event Logs ----
    def append_event_log(self, category: str, message: str, session_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            logs = self.read("event_logs")
            valid_cat = category if category in {"network", "packets", "security", "system"} else "network"
            record = {
                "log_id": generate_id("log"),
                "session_id": session_id,
                "category": valid_cat,
                "message": str(message)[:500],
                "timestamp": utc_now_iso(),
            }
            logs.insert(0, record)
            self.write("event_logs", logs[:500])
            return record

    def list_event_logs(self, category: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        logs = self.read("event_logs")
        if category and category != "all":
            logs = [l for l in logs if l.get("category") == category]
        return logs[:limit]

    def clear_event_logs(self) -> None:
        self.write("event_logs", [])
