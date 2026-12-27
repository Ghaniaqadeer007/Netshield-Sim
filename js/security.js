/**
 * @fileoverview NetShield Sim - Security & Attack Simulation Engine
 * DoS Flood, Port Scan, Traffic Metering, Anomaly Detection, and Automated Firewall Defense.
 * Matches DESIGN.md §2.2, §6.6 and Prompt §5 specifications.
 */

import { getState, getNode, updateSim, addAlert, updateAlert, recomputeHealth, addLog, notify } from './state.js';
import { findShortestPath } from './routing.js';
import { sendPacket, clearAllPackets } from './packets.js';
import { showToast, generateId, formatTime } from './utils.js';
import {
  recordAttackOnBackend,
  stopAttackOnBackend,
  syncAlertOnBackend,
  updateAlertOnBackend,
  applyFirewallRule,
  updateFirewallRuleOnBackend,
  deleteFirewallRuleOnBackend
} from './api.js';

let attackTimer = null;
let trafficMeterTimer = null;
let defenseTimeout = null;
let currentBackendAttackId = null;

const FLOOD_THRESHOLD_RPS = 100;
const SCAN_THRESHOLD_PORTS = 15;

const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 119, 123, 143, 161, 194, 443, 445, 993, 995, 3306, 3389, 5432, 8080, 8443];

/**
 * Starts an attack simulation.
 * @param {{ type: 'flood'|'scan', sourceId: string, targetId: string, intensity: 'low'|'medium'|'high' }} config 
 * @returns {boolean}
 */
export function startAttack({ type = 'flood', sourceId, targetId, intensity = 'medium' }) {
  stopAttack(); // Stop any existing attack

  const state = getState();
  const attackerNode = getNode(sourceId);
  const targetNode = getNode(targetId);

  if (!attackerNode || !targetNode) {
    showToast('Please select both an attacker device and a target server.', 'warning');
    return false;
  }

  if (attackerNode.status === 'disabled') {
    showToast('The attacker device is switched off.', 'warning');
    return false;
  }

  if (targetNode.status === 'disabled') {
    showToast('The target server is switched off.', 'warning');
    return false;
  }

  if (attackerNode.blocked) {
    showToast(`${attackerNode.label} is currently blocked by the firewall. Unblock it to test attacks.`, 'warning');
    return false;
  }

  const route = findShortestPath(state.nodes, state.links, sourceId, targetId);
  if (!route) {
    showToast('No working route exists between the attacker and the target server.', 'danger');
    return false;
  }

  // Set attack state
  updateSim({
    attack: {
      type,
      sourceId,
      targetId,
      intensity,
      startTime: Date.now()
    },
    trafficRps: 0,
    scannedPortsCount: 0
  });

  recomputeHealth();
  notify('ATTACK_STARTED', { type, sourceId, targetId });

  // Sync attack start to Flask Security Engine (non-blocking)
  recordAttackOnBackend({
    type,
    sourceNode: { id: attackerNode.id, label: attackerNode.label, ip: attackerNode.ip },
    targetNode: { id: targetNode.id, label: targetNode.label, ip: targetNode.ip },
    intensity
  }).then((res) => {
    if (res?.attack?.attack_id) {
      currentBackendAttackId = res.attack.attack_id;
    }
  });

  if (type === 'flood') {
    startFloodSimulation(attackerNode, targetNode, intensity);
  } else {
    startPortScanSimulation(attackerNode, targetNode, intensity);
  }

  return true;
}

/**
 * Executes a simulated DoS Flood.
 */
function startFloodSimulation(attacker, target, intensity) {
  const rpsMap = { low: 60, medium: 140, high: 280 };
  const targetRps = rpsMap[intensity] || 140;
  const packetIntervalMs = intensity === 'high' ? 30 : (intensity === 'medium' ? 60 : 100);

  addLog('security', `[SIMULATION] Flood attack initiated from ${attacker.label} targeting ${target.label}.`);
  showToast(`Simulated flood attack started on ${target.label}.`, 'danger');

  let currentRps = 0;
  let alertTriggered = false;
  let alertId = null;

  // Stream packets
  attackTimer = setInterval(() => {
    const currentState = getState();
    const attackerNow = getNode(attacker.id);
    if (!currentState.sim.attack || !attackerNow || attackerNow.blocked) {
      stopAttack();
      return;
    }

    // Use the current best route, and stop once if the target can't be reached any more
    const liveRoute = findShortestPath(currentState.nodes, currentState.links, attacker.id, target.id);
    if (!liveRoute) {
      stopAttack();
      addLog('security', `[SIMULATION] Attack stopped: ${attacker.label} can no longer reach ${target.label}.`);
      showToast(`Attack stopped: no working route to ${target.label}.`, 'warning');
      return;
    }

    sendPacket(liveRoute.path, liveRoute.totalCost, { type: 'flood', silent: true });
  }, packetIntervalMs);

  // Meter update loop
  trafficMeterTimer = setInterval(() => {
    const currentState = getState();
    if (!currentState.sim.attack) return;

    // Ramp up RPS smoothly
    currentRps = Math.min(targetRps, currentRps + Math.floor(Math.random() * 25) + 15);
    updateSim({ trafficRps: currentRps });

    // Detection Check
    if (currentRps >= FLOOD_THRESHOLD_RPS && !alertTriggered) {
      alertTriggered = true;
      const alertMsg = `Too much traffic (${currentRps} req/s) is hitting ${target.label}. This looks like a flood attack from ${attacker.label}.`;
      alertId = addAlert({
        type: 'flood',
        severity: 'critical',
        attackerId: attacker.id,
        nodeId: target.id,
        message: alertMsg
      });
      syncAlertOnBackend({
        id: alertId,
        attackId: currentBackendAttackId,
        nodeId: target.id,
        type: 'flood',
        severity: 'critical',
        message: alertMsg
      });

      // Automated Defense
      if (currentState.ui.autoDefense) {
        showToast('Anomaly detected! Automated defense will engage in 2 seconds...', 'warning');
        defenseTimeout = setTimeout(() => {
          applyFirewallBlock(attacker.id, alertId, 'Automated defense rule: Flood DoS mitigation.', 'block');
        }, 2000);
      } else {
        showToast(`Critical flood detected on ${target.label}! Auto-defense is OFF. Click "Block Now" to mitigate.`, 'danger', 6000);
      }
    }
  }, 200);
}

/**
 * Executes a simulated Port Scan.
 */
function startPortScanSimulation(attacker, target, intensity) {
  addLog('security', `[SIMULATION] Port scan initiated from ${attacker.label} towards ${target.label}.`);
  showToast(`Simulated port scan started on ${target.label}.`, 'warning');

  const intervalMs = intensity === 'high' ? 120 : (intensity === 'medium' ? 240 : 400);
  let portIndex = 0;
  let scannedCount = 0;
  let alertTriggered = false;
  let alertId = null;

  attackTimer = setInterval(() => {
    const currentState = getState();
    const attackerNow = getNode(attacker.id);
    if (!currentState.sim.attack || !attackerNow || attackerNow.blocked) {
      stopAttack();
      return;
    }

    // Use the current best route, and stop once if the target can't be reached any more
    const liveRoute = findShortestPath(currentState.nodes, currentState.links, attacker.id, target.id);
    if (!liveRoute) {
      stopAttack();
      addLog('security', `[SIMULATION] Attack stopped: ${attacker.label} can no longer reach ${target.label}.`);
      showToast(`Attack stopped: no working route to ${target.label}.`, 'warning');
      return;
    }

    const port = COMMON_PORTS[portIndex % COMMON_PORTS.length];
    portIndex++;
    scannedCount++;

    updateSim({
      scannedPortsCount: scannedCount,
      trafficRps: Math.floor(Math.random() * 8) + 2
    });

    sendPacket(liveRoute.path, liveRoute.totalCost, { type: 'scan', port, silent: true });

    // Detection Check: > 15 ports scanned
    if (scannedCount >= SCAN_THRESHOLD_PORTS && !alertTriggered) {
      alertTriggered = true;
      const alertMsg = `${attacker.label} is checking many doors (ports) on ${target.label}, which may be a snooping attempt.`;
      alertId = addAlert({
        type: 'scan',
        severity: 'warning',
        attackerId: attacker.id,
        nodeId: target.id,
        message: alertMsg
      });
      syncAlertOnBackend({
        id: alertId,
        attackId: currentBackendAttackId,
        nodeId: target.id,
        type: 'scan',
        severity: 'warning',
        message: alertMsg
      });

      if (currentState.ui.autoDefense) {
        showToast('Port scan detected! Applying rate-limit firewall in 2 seconds...', 'warning');
        defenseTimeout = setTimeout(() => {
          applyFirewallBlock(attacker.id, alertId, 'Automated defense rule: Suspicious port scan rate-limited.', 'rate-limit');
        }, 2000);
      } else {
        showToast(`Port scan detected on ${target.label}! Auto-defense is OFF. Click "Block Now" to mitigate.`, 'warning', 6000);
      }
    }
  }, intervalMs);
}

/**
 * Halts active attack simulation and resets traffic meters.
 */
export function stopAttack() {
  if (attackTimer) {
    clearInterval(attackTimer);
    attackTimer = null;
  }
  if (trafficMeterTimer) {
    clearInterval(trafficMeterTimer);
    trafficMeterTimer = null;
  }
  if (defenseTimeout) {
    clearTimeout(defenseTimeout);
    defenseTimeout = null;
  }

  if (currentBackendAttackId) {
    stopAttackOnBackend(currentBackendAttackId, 'stopped');
    currentBackendAttackId = null;
  }

  updateSim({
    attack: null,
    trafficRps: 0,
    scannedPortsCount: 0
  });

  recomputeHealth();
  notify('ATTACK_STOPPED');
}

/**
 * Applies a firewall rule to block or rate-limit a suspicious node.
 * @param {string} targetNodeId 
 * @param {string} [alertId] 
 * @param {string} [reason] 
 * @param {'block'|'rate-limit'|'allow'} [actionType='block']
 */
export function applyFirewallBlock(targetNodeId, alertId = null, reason = 'Firewall block rule', actionType = 'block') {
  const state = getState();
  const node = getNode(targetNodeId);
  if (!node) return;

  // Mark node as blocked/mitigated in state
  node.blocked = true;

  // Stop attack if this node was attacking
  if (state.sim.attack && state.sim.attack.sourceId === targetNodeId) {
    if (currentBackendAttackId) {
      stopAttackOnBackend(currentBackendAttackId, 'mitigated');
      currentBackendAttackId = null;
    }
    stopAttack();
  }

  const displayAction = actionType === 'rate-limit' ? 'RATE-LIMIT' : 'DROP (Block)';

  // Create firewall rule entry
  const existingRule = state.firewallRules.find(r => r.targetNodeId === targetNodeId);
  let rule = existingRule;
  if (!existingRule) {
    rule = {
      id: generateId('rule'),
      targetNodeId,
      targetLabel: node.label,
      targetIp: node.ip,
      action: displayAction,
      actionType,
      enabled: true,
      priority: actionType === 'block' ? 10 : 20,
      reason,
      createdAt: new Date().toISOString()
    };
    state.firewallRules.unshift(rule);

    // Persist rule to Flask JSON store
    applyFirewallRule({
      id: rule.id,
      targetNodeId,
      targetLabel: node.label,
      targetIp: node.ip,
      action: actionType,
      enabled: true,
      priority: rule.priority || 10,
      reason,
      alertId
    });
  } else {
    // Switch the existing rule back on, with the newly requested action
    Object.assign(rule, { enabled: true, action: displayAction, actionType, reason });
    updateFirewallRuleOnBackend(rule.id, { enabled: true, action: actionType });
  }

  const mitigationMsg = actionType === 'rate-limit'
    ? `Protected: ${node.label} was rate-limited.`
    : `Protected: ${node.label} was blocked.`;

  // Close the linked alert and any other open alert caused by this attacker
  state.alerts.forEach(a => {
    if (!a.mitigated && (a.id === alertId || a.attackerId === targetNodeId)) {
      updateAlert(a.id, {
        mitigated: true,
        mitigationText: mitigationMsg
      });
      updateAlertOnBackend(a.id, { mitigated: true, mitigationText: mitigationMsg });
    }
  });

  addLog('security', `[FIREWALL] Rule applied (${displayAction}): ${node.label} (${node.ip}) has been mitigated.`);
  showToast(`Firewall rule applied (${displayAction}): ${node.label} mitigated.`, 'success');

  recomputeHealth();
  notify('FIREWALL_RULES_UPDATED');
  notify('NODE_UPDATED', node);
}

/**
 * Toggles a firewall rule's enabled status.
 * @param {string} ruleId 
 */
export function toggleFirewallRule(ruleId) {
  const state = getState();
  const rule = state.firewallRules.find(r => r.id === ruleId);
  if (!rule) return;

  rule.enabled = !rule.enabled;
  const node = getNode(rule.targetNodeId);
  if (node) {
    node.blocked = rule.enabled;
    notify('NODE_UPDATED', node);
  }

  updateFirewallRuleOnBackend(ruleId, { enabled: rule.enabled });
  addLog('security', `Firewall rule ${rule.id} ${rule.enabled ? 'enabled' : 'disabled'}.`);
  showToast(`Firewall rule ${rule.enabled ? 'activated' : 'deactivated'}.`, 'info');
  recomputeHealth();
  notify('FIREWALL_RULES_UPDATED');
}

/**
 * Removes a firewall rule.
 * @param {string} ruleId 
 */
export function removeFirewallRule(ruleId) {
  const state = getState();
  const index = state.firewallRules.findIndex(r => r.id === ruleId);
  if (index === -1) return;

  const [rule] = state.firewallRules.splice(index, 1);
  const node = getNode(rule.targetNodeId);
  if (node) {
    node.blocked = false;
    notify('NODE_UPDATED', node);
  }

  deleteFirewallRuleOnBackend(ruleId);
  addLog('security', `Firewall rule for ${rule.targetLabel} removed.`);
  showToast(`Firewall rule removed. ${rule.targetLabel} is unblocked.`, 'info');
  recomputeHealth();
  notify('FIREWALL_RULES_UPDATED');
}
