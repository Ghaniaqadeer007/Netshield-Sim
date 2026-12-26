"""
NetShield Sim - Backend Security & Threat Detection Engine
Evaluates simulated DoS Flood & Port Scan events, checks anomaly thresholds,
raises plain-English alerts, and applies automated firewall mitigation rules.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from backend.storage import JSONStore, utc_now_iso

FLOOD_THRESHOLD_RPS = 100
SCAN_THRESHOLD_PORTS = 15

INTENSITY_RPS_MAP = {
    "low": 60,
    "medium": 140,
    "high": 280,
}

INTENSITY_PORTS_MAP = {
    "low": 12,
    "medium": 18,
    "high": 21,
}


def evaluate_attack(
    store: JSONStore,
    attack_type: str,
    source_node: Dict[str, Any],
    target_node: Dict[str, Any],
    intensity: str = "medium",
    auto_defense: bool = False,
    session_id: Optional[str] = None,
    observed_rps: Optional[int] = None,
    observed_ports: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Records a simulated attack event, evaluates anomaly thresholds,
    optionally raises a plain-English alert, and (if requested) applies a firewall rule.
    """
    attack_type = "scan" if attack_type == "scan" else "flood"
    intensity = intensity if intensity in {"low", "medium", "high"} else "medium"

    src_id = source_node.get("id", "unknown")
    src_label = source_node.get("label", src_id)
    src_ip = source_node.get("ip", "")
    dst_id = target_node.get("id", "unknown")
    dst_label = target_node.get("label", dst_id)

    rps = observed_rps if observed_rps is not None else INTENSITY_RPS_MAP[intensity]
    ports = observed_ports if observed_ports is not None else INTENSITY_PORTS_MAP[intensity]

    metrics = {
        "rps": rps if attack_type == "flood" else 5,
        "scannedPorts": ports if attack_type == "scan" else 0,
        "thresholdRps": FLOOD_THRESHOLD_RPS,
        "thresholdPorts": SCAN_THRESHOLD_PORTS,
    }

    attack = store.record_attack({
        "session_id": session_id,
        "source_node_id": src_id,
        "target_node_id": dst_id,
        "attack_type": attack_type,
        "intensity": intensity,
        "status": "active",
        "metrics": metrics,
    })

    store.append_event_log(
        "security",
        f"[BACKEND] Simulated {attack_type} attack logged: {src_label} -> {dst_label} (intensity: {intensity}).",
        session_id=session_id,
    )

    anomaly_detected = False
    alert = None
    firewall_rule = None

    if attack_type == "flood" and metrics["rps"] >= FLOOD_THRESHOLD_RPS:
        anomaly_detected = True
        alert = store.add_alert({
            "session_id": session_id,
            "attack_id": attack["attack_id"],
            "affected_node": dst_id,
            "type": "flood",
            "severity": "critical",
            "message": f"Too much traffic ({metrics['rps']} req/s) is hitting {dst_label}. This looks like a flood attack from {src_label}.",
            "mitigated": False,
        })
    elif attack_type == "scan" and metrics["scannedPorts"] >= SCAN_THRESHOLD_PORTS:
        anomaly_detected = True
        alert = store.add_alert({
            "session_id": session_id,
            "attack_id": attack["attack_id"],
            "affected_node": dst_id,
            "type": "scan",
            "severity": "warning",
            "message": f"{src_label} is checking many doors (ports) on {dst_label}, which may be a snooping attempt.",
            "mitigated": False,
        })

    if anomaly_detected and auto_defense:
        action = "block" if attack_type == "flood" else "rate-limit"
        reason = (
            "Automated defense rule: Flood DoS mitigation."
            if attack_type == "flood"
            else "Automated defense rule: Suspicious port scan mitigated."
        )
        firewall_rule = store.add_firewall_rule({
            "session_id": session_id,
            "creator": "auto-defense",
            "target_node_id": src_id,
            "target_label": src_label,
            "target_ip": src_ip,
            "action": action,
            "enabled": True,
            "priority": 10,
            "reason": reason,
        })
        if alert:
            alert = store.update_alert(alert["alert_id"], {
                "mitigated": True,
                "mitigation_text": f"Protected: {src_label} was mitigated ({action}).",
            })
        attack = store.update_attack(attack["attack_id"], {
            "status": "mitigated",
            "ended_at": utc_now_iso(),
        })
        store.append_event_log(
            "security",
            f"[BACKEND FIREWALL] Auto-applied {action} rule on {src_label} ({src_ip}).",
            session_id=session_id,
        )

    return {
        "attack": attack,
        "anomalyDetected": anomaly_detected,
        "alert": alert,
        "firewallRule": firewall_rule,
    }
