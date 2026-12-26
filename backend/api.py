"""
NetShield Sim - Flask REST API Gateway
Exposes validated JSON REST endpoints for Topologies, Sessions, NetworkX Routing,
Attack Evaluation, Defense Alerts, Firewall Rules, Packet Logs, and Event Logs.
"""

from __future__ import annotations

import networkx as nx
from flask import Blueprint, current_app, jsonify, request

from backend.routing_engine import benchmark_dijkstra, compute_shortest_path
from backend.security_engine import evaluate_attack
from backend.storage import JSONStore, utc_now_iso, validate_topology

api_bp = Blueprint("api", __name__, url_prefix="/api")


def get_store() -> JSONStore:
    return current_app.config["JSON_STORE"]


# ---------------- Health ----------------
@api_bp.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "NetShield Sim Backend API",
        "storage": "json-files",
        "routingEngine": f"networkx-{nx.__version__}",
        "timestamp": utc_now_iso(),
    })


# ---------------- Topologies ----------------
@api_bp.route("/topologies", methods=["GET"])
def list_topologies():
    store = get_store()
    return jsonify({"topologies": store.list_topologies()})


@api_bp.route("/topologies", methods=["POST"])
def save_topology():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    topology = payload.get("topology", payload)
    valid, error = validate_topology(topology)
    if not valid:
        return jsonify({"success": False, "error": error}), 400

    name = payload.get("name") or topology.get("name") or "Untitled Network"
    description = payload.get("description", "")
    topo_id = payload.get("id")

    store = get_store()
    saved = store.save_topology(name=name, topology=topology, description=description, topo_id=topo_id)
    store.append_event_log("network", f"Saved topology '{saved['name']}' to backend JSON store.")
    return jsonify({"success": True, "id": saved["id"], "entry": saved}), 201


@api_bp.route("/topologies/<path:topo_id>", methods=["GET"])
def get_topology(topo_id: str):
    store = get_store()
    entry = store.get_topology(topo_id)
    if not entry:
        return jsonify({"success": False, "error": f"Topology '{topo_id}' not found."}), 404
    return jsonify({"success": True, "entry": entry, "topology": entry["topology"]})


@api_bp.route("/topologies/<path:topo_id>", methods=["DELETE"])
def delete_topology(topo_id: str):
    store = get_store()
    deleted = store.delete_topology(topo_id)
    if not deleted:
        return jsonify({"success": False, "error": f"Topology '{topo_id}' not found."}), 404
    store.append_event_log("network", f"Deleted topology '{topo_id}' from backend JSON store.")
    return jsonify({"success": True, "id": topo_id})


# ---------------- Sessions ----------------
@api_bp.route("/sessions", methods=["GET"])
def list_sessions():
    store = get_store()
    return jsonify({"sessions": store.list_sessions()})


@api_bp.route("/sessions", methods=["POST"])
def create_session():
    payload = request.get_json(silent=True) or {}
    store = get_store()
    session = store.create_session(
        topology_name=payload.get("topologyName", "Office Network"),
        settings=payload.get("settings", {}),
    )
    return jsonify({"success": True, "session": session}), 201


@api_bp.route("/sessions/<session_id>", methods=["PATCH"])
def update_session(session_id: str):
    payload = request.get_json(silent=True) or {}
    store = get_store()
    updated = store.update_session(
        session_id=session_id,
        status=payload.get("status"),
        settings=payload.get("settings"),
    )
    if not updated:
        return jsonify({"success": False, "error": "Session not found."}), 404
    return jsonify({"success": True, "session": updated})


# ---------------- Routing (NetworkX Dijkstra) ----------------
@api_bp.route("/route", methods=["POST"])
def calculate_route():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    topology = payload.get("topology") or {
        "nodes": payload.get("nodes", []),
        "links": payload.get("links", []),
    }
    valid, error = validate_topology(topology)
    if not valid:
        return jsonify({"success": False, "error": error}), 400

    source = payload.get("source") or payload.get("sourceId")
    destination = payload.get("destination") or payload.get("targetId")
    if not source or not destination:
        return jsonify({"success": False, "error": "Both 'source' and 'destination' node IDs are required."}), 400
    if source == destination:
        return jsonify({"success": False, "error": "Source and destination must be different devices."}), 400

    route = compute_shortest_path(topology["nodes"], topology["links"], source, destination)
    store = get_store()

    if route is None:
        store.append_packet_log({
            "session_id": payload.get("sessionId"),
            "source_node_id": source,
            "target_node_id": destination,
            "route": [],
            "delivery_status": "unreachable",
        })
        return jsonify({"success": False, "reachable": False, "route": None, "error": "No working path found."}), 200

    if payload.get("logPacket", True):
        store.append_packet_log({
            "session_id": payload.get("sessionId"),
            "source_node_id": source,
            "target_node_id": destination,
            "route": route["path"],
            "total_cost": route["totalCost"],
            "hops": route["hops"],
            "delivery_status": "routed",
            "metadata": {"engine": route["engine"], "computeTimeMs": route["computeTimeMs"]},
        })

    return jsonify({"success": True, "reachable": True, **route})


@api_bp.route("/route/benchmark", methods=["GET"])
def route_benchmark():
    nodes = min(500, max(10, request.args.get("nodes", default=100, type=int)))
    result = benchmark_dijkstra(node_count=nodes)
    return jsonify({"success": True, **result})


# ---------------- Attacks ----------------
@api_bp.route("/attacks", methods=["GET"])
def list_attacks():
    store = get_store()
    return jsonify({"attacks": store.list_attacks()})


@api_bp.route("/attacks", methods=["POST"])
def trigger_attack():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    attack_type = payload.get("type", "flood")
    if attack_type not in {"flood", "scan"}:
        return jsonify({"success": False, "error": "Attack type must be 'flood' or 'scan'."}), 400

    source_node = payload.get("sourceNode") or {
        "id": payload.get("sourceNodeId"),
        "label": payload.get("sourceLabel") or payload.get("sourceNodeId"),
        "ip": payload.get("sourceIp", ""),
    }
    target_node = payload.get("targetNode") or {
        "id": payload.get("targetNodeId"),
        "label": payload.get("targetLabel") or payload.get("targetNodeId"),
        "ip": payload.get("targetIp", ""),
    }

    if not source_node.get("id") or not target_node.get("id"):
        return jsonify({"success": False, "error": "Both source and target node IDs are required."}), 400

    store = get_store()
    result = evaluate_attack(
        store=store,
        attack_type=attack_type,
        source_node=source_node,
        target_node=target_node,
        intensity=payload.get("intensity", "medium"),
        auto_defense=bool(payload.get("autoDefense", False)),
        session_id=payload.get("sessionId"),
        observed_rps=payload.get("observedRps"),
        observed_ports=payload.get("observedPorts"),
    )
    return jsonify({"success": True, **result}), 201


@api_bp.route("/attacks/<attack_id>/stop", methods=["POST"])
def stop_attack_endpoint(attack_id: str):
    payload = request.get_json(silent=True) or {}
    store = get_store()
    updated = store.update_attack(attack_id, {
        "status": payload.get("status", "stopped"),
        "ended_at": utc_now_iso(),
    })
    if not updated:
        return jsonify({"success": False, "error": "Attack record not found."}), 404
    return jsonify({"success": True, "attack": updated})


# ---------------- Alerts ----------------
@api_bp.route("/alerts", methods=["GET"])
def get_alerts():
    store = get_store()
    return jsonify({"alerts": store.list_alerts()})


@api_bp.route("/alerts", methods=["POST"])
def create_alert():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400
    store = get_store()
    alert = store.add_alert({
        "alert_id": payload.get("id"),
        "session_id": payload.get("sessionId"),
        "attack_id": payload.get("attackId"),
        "affected_node": payload.get("nodeId") or payload.get("affectedNode"),
        "type": payload.get("type", "flood"),
        "severity": payload.get("severity", "warning"),
        "message": payload.get("message", ""),
        "mitigated": payload.get("mitigated", False),
        "mitigation_text": payload.get("mitigationText", ""),
    })
    return jsonify({"success": True, "alert": alert}), 201


@api_bp.route("/alerts/<alert_id>", methods=["PATCH"])
def patch_alert(alert_id: str):
    payload = request.get_json(silent=True) or {}
    store = get_store()
    updated = store.update_alert(alert_id, {
        "mitigated": bool(payload.get("mitigated", True)),
        "mitigation_text": payload.get("mitigationText", ""),
    })
    if not updated:
        return jsonify({"success": False, "error": "Alert not found."}), 404
    return jsonify({"success": True, "alert": updated})


# ---------------- Firewall Rules ----------------
@api_bp.route("/firewall", methods=["GET"])
def list_firewall_rules():
    store = get_store()
    return jsonify({"rules": store.list_firewall_rules()})


@api_bp.route("/firewall", methods=["POST"])
def apply_firewall():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    target_node_id = payload.get("targetNodeId") or payload.get("target_node_id")
    if not target_node_id:
        return jsonify({"success": False, "error": "targetNodeId is required."}), 400

    store = get_store()
    rule = store.add_firewall_rule({
        "rule_id": payload.get("id"),
        "topology_id": payload.get("topologyId"),
        "session_id": payload.get("sessionId"),
        "creator": payload.get("creator", "admin"),
        "target_node_id": target_node_id,
        "target_label": payload.get("targetLabel", target_node_id),
        "target_ip": payload.get("targetIp", ""),
        "action": payload.get("action", "block"),
        "enabled": payload.get("enabled", True),
        "priority": payload.get("priority", 100),
        "expiry": payload.get("expiry"),
        "reason": payload.get("reason", "Firewall rule applied"),
    })

    alert_id = payload.get("alertId")
    if alert_id:
        store.update_alert(alert_id, {
            "mitigated": True,
            "mitigation_text": f"Protected: {rule['target_label']} mitigated ({rule['action']}).",
        })

    store.append_event_log(
        "security",
        f"[FIREWALL] Rule '{rule['action']}' applied to {rule['target_label']} ({rule['target_ip']}).",
        session_id=payload.get("sessionId"),
    )
    return jsonify({"success": True, "rule": rule}), 201


@api_bp.route("/firewall/<rule_id>", methods=["PATCH"])
def update_firewall(rule_id: str):
    payload = request.get_json(silent=True) or {}
    store = get_store()
    updated = store.update_firewall_rule(rule_id, payload)
    if not updated:
        return jsonify({"success": False, "error": "Firewall rule not found."}), 404
    return jsonify({"success": True, "rule": updated})


@api_bp.route("/firewall/<rule_id>", methods=["DELETE"])
def delete_firewall(rule_id: str):
    store = get_store()
    deleted = store.delete_firewall_rule(rule_id)
    if not deleted:
        return jsonify({"success": False, "error": "Firewall rule not found."}), 404
    return jsonify({"success": True, "rule_id": rule_id})


# ---------------- Event Logs & Packet Logs ----------------
@api_bp.route("/logs", methods=["GET"])
def list_logs():
    store = get_store()
    category = request.args.get("category")
    limit = min(500, max(1, request.args.get("limit", default=200, type=int)))
    return jsonify({"logs": store.list_event_logs(category=category, limit=limit)})


@api_bp.route("/logs", methods=["POST"])
def append_log():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("message"):
        return jsonify({"success": False, "error": "'message' is required."}), 400
    store = get_store()
    entry = store.append_event_log(
        category=payload.get("category", "network"),
        message=payload["message"],
        session_id=payload.get("sessionId"),
    )
    return jsonify({"success": True, "log": entry}), 201


@api_bp.route("/logs", methods=["DELETE"])
def clear_logs():
    store = get_store()
    store.clear_event_logs()
    return jsonify({"success": True})


@api_bp.route("/packets", methods=["GET"])
def list_packet_logs():
    store = get_store()
    limit = min(500, max(1, request.args.get("limit", default=100, type=int)))
    return jsonify({"packets": store.list_packet_logs(limit=limit)})


@api_bp.route("/packets", methods=["POST"])
def record_packet_log():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400
    store = get_store()
    record = store.append_packet_log(payload)
    return jsonify({"success": True, "packet": record}), 201
