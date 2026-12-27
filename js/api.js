/**
 * @fileoverview NetShield Sim - Flask REST API Client Adapter
 * Connects the browser UI to the Python Flask + NetworkX + JSON backend (/api/*),
 * with seamless fallback to local in-browser simulation when the backend is offline.
 */

import { getState, setTopology, addLog } from './state.js';
import { findShortestPath } from './routing.js';
import {
  saveTopologyToSlot,
  loadTopologyFromSlot,
  getSavedTopologies,
  deleteTopologySlot
} from './storage.js';

function resolveApiBaseUrl() {
  if (typeof window !== 'undefined' && window.location && window.location.protocol.startsWith('http')) {
    return '/api';
  }
  return 'http://localhost:5000/api';
}

export const CONFIG = {
  USE_BACKEND: true,
  API_BASE_URL: resolveApiBaseUrl()
};

let backendOnline = false;
let activeSessionId = null;
let backendInfo = null;

export function isBackendOnline() {
  return backendOnline;
}

export function getActiveSessionId() {
  return activeSessionId;
}

export function getBackendInfo() {
  return backendInfo;
}

async function apiRequest(path, options = {}) {
  const url = `${CONFIG.API_BASE_URL}${path}`;
  const response = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `API error ${response.status}`);
  }
  return data;
}

/**
 * Checks whether the Flask + NetworkX backend is reachable.
 * GET /api/health
 */
export async function checkBackendHealth() {
  if (!CONFIG.USE_BACKEND) {
    backendOnline = false;
    return null;
  }
  try {
    const data = await apiRequest('/health', { method: 'GET' });
    backendOnline = data && data.status === 'ok';
    backendInfo = data;
    return data;
  } catch {
    backendOnline = false;
    backendInfo = null;
    return null;
  }
}

/**
 * Starts a simulation session on the Flask backend.
 * POST /api/sessions
 */
export async function startSession(topologyName = 'Office Network', settings = {}) {
  if (!CONFIG.USE_BACKEND || !backendOnline) return null;
  try {
    const data = await apiRequest('/sessions', {
      method: 'POST',
      body: JSON.stringify({ topologyName, settings })
    });
    activeSessionId = data?.session?.session_id || null;
    return data.session;
  } catch {
    return null;
  }
}

/**
 * Saves a topology configuration to Flask JSON storage (and mirrors locally).
 * POST /api/topologies
 */
export async function saveTopology(slotName, topology) {
  const name = (slotName || topology?.name || `Topology-${Date.now()}`).trim();
  // Always keep local fallback copy too
  saveTopologyToSlot(name);

  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      const state = getState();
      const payload = topology || {
        name,
        nodes: state.nodes,
        links: state.links,
        firewallRules: state.firewallRules
      };
      const data = await apiRequest('/topologies', {
        method: 'POST',
        body: JSON.stringify({ id: name, name, topology: payload })
      });
      return { success: Boolean(data.success), id: data.id || name, source: 'backend' };
    } catch (err) {
      console.warn('Backend topology save failed, kept local copy:', err);
    }
  }

  return { success: true, id: name, source: 'local' };
}

/**
 * Loads a topology configuration by ID from Flask JSON storage or local fallback.
 * GET /api/topologies/:id
 */
export async function loadTopology(id) {
  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      const data = await apiRequest(`/topologies/${encodeURIComponent(id)}`, { method: 'GET' });
      if (data && data.topology) {
        setTopology(data.topology);
        addLog('network', `Loaded topology "${data.entry?.name || id}" from Flask JSON store.`);
        return data.topology;
      }
    } catch (err) {
      console.warn('Backend topology load failed, trying local slot:', err);
    }
  }

  const topologies = getSavedTopologies();
  const entry = topologies[id];
  if (entry) {
    loadTopologyFromSlot(id);
    return entry.topology;
  }
  return null;
}

/**
 * Lists all saved topologies from Flask JSON storage (merged with any local-only slots).
 * GET /api/topologies
 */
export async function listTopologies() {
  const merged = new Map();

  // Add local slots first
  const localTopologies = getSavedTopologies();
  for (const key of Object.keys(localTopologies)) {
    const item = localTopologies[key];
    merged.set(key, {
      id: key,
      name: item.name,
      savedAt: item.savedAt,
      nodeCount: item.nodeCount,
      linkCount: item.linkCount,
      source: 'local'
    });
  }

  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      const data = await apiRequest('/topologies', { method: 'GET' });
      if (Array.isArray(data.topologies)) {
        for (const item of data.topologies) {
          merged.set(item.id, { ...item, source: 'backend' });
        }
      }
    } catch (err) {
      console.warn('Backend listTopologies failed, using local list:', err);
    }
  }

  return Array.from(merged.values());
}

/**
 * Deletes a saved topology slot from backend JSON storage and local storage.
 * DELETE /api/topologies/:id
 */
export async function deleteTopology(id) {
  let deleted = deleteTopologySlot(id);
  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      await apiRequest(`/topologies/${encodeURIComponent(id)}`, { method: 'DELETE' });
      deleted = true;
    } catch {
      // Slot might only exist locally
    }
  }
  return deleted;
}

/**
 * Computes shortest path between two nodes using Flask + NetworkX Dijkstra,
 * falling back to local JS Dijkstra if offline.
 * POST /api/route
 */
export async function computeRoute(topology, sourceId, targetId) {
  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      const data = await apiRequest('/route', {
        method: 'POST',
        body: JSON.stringify({
          topology,
          source: sourceId,
          destination: targetId,
          sessionId: activeSessionId,
          logPacket: true
        })
      });
      if (!data.reachable) return null;
      return {
        path: data.path,
        linkIds: data.linkIds,
        totalCost: data.totalCost,
        hops: data.hops,
        stepDetails: data.stepDetails,
        engine: data.engine || 'networkx-dijkstra',
        computeTimeMs: data.computeTimeMs
      };
    } catch (err) {
      console.warn('Backend /api/route failed, falling back to local Dijkstra:', err);
    }
  }

  return findShortestPath(topology.nodes, topology.links, sourceId, targetId);
}

/**
 * Logs & evaluates a simulated attack on the Flask Security Engine.
 * POST /api/attacks
 */
export async function recordAttackOnBackend({ type, sourceNode, targetNode, intensity = 'medium' }) {
  if (!CONFIG.USE_BACKEND || !backendOnline) return null;
  try {
    return await apiRequest('/attacks', {
      method: 'POST',
      body: JSON.stringify({
        type,
        sourceNode,
        targetNode,
        intensity,
        autoDefense: false,
        observedRps: 0,
        observedPorts: 0,
        sessionId: activeSessionId
      })
    });
  } catch {
    return null;
  }
}

/**
 * Marks an active attack stopped/mitigated on the Flask backend.
 * POST /api/attacks/:id/stop
 */
export async function stopAttackOnBackend(attackId, status = 'stopped') {
  if (!CONFIG.USE_BACKEND || !backendOnline || !attackId) return null;
  try {
    return await apiRequest(`/attacks/${encodeURIComponent(attackId)}/stop`, {
      method: 'POST',
      body: JSON.stringify({ status })
    });
  } catch {
    return null;
  }
}

/**
 * Records a defense alert in the Flask JSON store.
 * POST /api/alerts
 */
export async function syncAlertOnBackend(alert) {
  if (!CONFIG.USE_BACKEND || !backendOnline) return null;
  try {
    return await apiRequest('/alerts', {
      method: 'POST',
      body: JSON.stringify({ ...alert, sessionId: activeSessionId })
    });
  } catch {
    return null;
  }
}

/**
 * Updates an alert's mitigation status on the Flask backend.
 * PATCH /api/alerts/:id
 */
export async function updateAlertOnBackend(alertId, updates) {
  if (!CONFIG.USE_BACKEND || !backendOnline || !alertId) return null;
  try {
    return await apiRequest(`/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      body: JSON.stringify(updates)
    });
  } catch {
    return null;
  }
}

/**
 * Retrieves alerts from Flask JSON storage or local state.
 * GET /api/alerts
 */
export async function getAlerts() {
  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      const data = await apiRequest('/alerts', { method: 'GET' });
      return data.alerts || [];
    } catch {
      // Fallback below
    }
  }
  return getState().alerts;
}

/**
 * Applies a firewall rule to the Flask JSON store.
 * POST /api/firewall
 */
export async function applyFirewallRule(rule) {
  if (!CONFIG.USE_BACKEND || !backendOnline) return { success: false };
  try {
    return await apiRequest('/firewall', {
      method: 'POST',
      body: JSON.stringify({ ...rule, sessionId: activeSessionId })
    });
  } catch {
    return { success: false };
  }
}

/**
 * Updates a firewall rule (enable/disable) on the Flask backend.
 * PATCH /api/firewall/:id
 */
export async function updateFirewallRuleOnBackend(ruleId, updates) {
  if (!CONFIG.USE_BACKEND || !backendOnline || !ruleId) return null;
  try {
    return await apiRequest(`/firewall/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: JSON.stringify(updates)
    });
  } catch {
    return null;
  }
}

/**
 * Deletes a firewall rule from the Flask backend.
 * DELETE /api/firewall/:id
 */
export async function deleteFirewallRuleOnBackend(ruleId) {
  if (!CONFIG.USE_BACKEND || !backendOnline || !ruleId) return null;
  try {
    return await apiRequest(`/firewall/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE'
    });
  } catch {
    return null;
  }
}

/**
 * Appends a log entry to the Flask JSON event log repository.
 * POST /api/logs
 */
export async function appendLog(entry) {
  if (CONFIG.USE_BACKEND && backendOnline) {
    try {
      await apiRequest('/logs', {
        method: 'POST',
        body: JSON.stringify({ ...entry, sessionId: activeSessionId })
      });
      return { success: true };
    } catch {
      // Fallback below
    }
  }
  addLog(entry.category, entry.message);
  return { success: true };
}
