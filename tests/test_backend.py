"""
NetShield Sim - Automated Backend & NFR Test Suite
Verifies Flask REST API, NetworkX Dijkstra routing, fault rerouting,
attack/defense security engine, JSON file persistence, and NFR targets.
"""

from __future__ import annotations

import concurrent.futures
import copy
import json
import tempfile
import time
import unittest
from pathlib import Path

from app import create_app

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_TOPOLOGY_PATH = BASE_DIR / "data" / "sample-topology.json"


class NetShieldBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.app = create_app(store_dir=self.tmp_dir.name)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        with open(SAMPLE_TOPOLOGY_PATH, "r", encoding="utf-8") as fh:
            self.sample_topology = json.load(fh)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_health_endpoint(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["storage"], "json-files")
        self.assertTrue(data["routingEngine"].startswith("networkx-"))

    def test_topology_crud_and_validation(self) -> None:
        # Save valid topology
        res = self.client.post("/api/topologies", json={
            "id": "lab-topo",
            "name": "Lab Topology",
            "topology": self.sample_topology,
        })
        self.assertEqual(res.status_code, 201)
        self.assertTrue(res.get_json()["success"])

        # List topologies
        res_list = self.client.get("/api/topologies")
        self.assertEqual(res_list.status_code, 200)
        items = res_list.get_json()["topologies"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], "lab-topo")

        # Load topology
        res_get = self.client.get("/api/topologies/lab-topo")
        self.assertEqual(res_get.status_code, 200)
        self.assertEqual(len(res_get.get_json()["topology"]["nodes"]), 9)

        # Reject invalid IPv4
        bad_topo = copy.deepcopy(self.sample_topology)
        bad_topo["nodes"][0]["ip"] = "999.1.1.1"
        res_bad = self.client.post("/api/topologies", json={"name": "Bad", "topology": bad_topo})
        self.assertEqual(res_bad.status_code, 400)

        # Delete topology
        res_del = self.client.delete("/api/topologies/lab-topo")
        self.assertEqual(res_del.status_code, 200)
        self.assertEqual(self.client.get("/api/topologies/lab-topo").status_code, 404)

    def test_networkx_dijkstra_and_fault_rerouting(self) -> None:
        # Primary path: PC-1 -> R1 -> R2 -> Server-1 (Cost: 7)
        res = self.client.post("/api/route", json={
            "topology": self.sample_topology,
            "source": "node-pc-1",
            "destination": "node-srv-1",
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["reachable"])
        self.assertEqual(data["engine"], "networkx-dijkstra")
        self.assertEqual(data["path"], ["node-pc-1", "node-r-1", "node-r-2", "node-srv-1"])
        self.assertEqual(data["totalCost"], 7)

        # Cut cable between R1 and R2 -> must reroute via R3 & R4 (Cost: 10)
        fault_topo = copy.deepcopy(self.sample_topology)
        for link in fault_topo["links"]:
            if {link["source"], link["target"]} == {"node-r-1", "node-r-2"}:
                link["status"] = "down"

        res_reroute = self.client.post("/api/route", json={
            "topology": fault_topo,
            "source": "node-pc-1",
            "destination": "node-srv-1",
        })
        reroute = res_reroute.get_json()
        self.assertTrue(reroute["reachable"])
        self.assertEqual(reroute["path"], ["node-pc-1", "node-r-1", "node-r-3", "node-r-4", "node-srv-1"])
        self.assertEqual(reroute["totalCost"], 10)

        # Switch off R1 -> destination unreachable from PC-1
        offline_topo = copy.deepcopy(self.sample_topology)
        for node in offline_topo["nodes"]:
            if node["id"] == "node-r-1":
                node["status"] = "disabled"

        res_unreach = self.client.post("/api/route", json={
            "topology": offline_topo,
            "source": "node-pc-1",
            "destination": "node-srv-1",
        })
        self.assertFalse(res_unreach.get_json()["reachable"])

    def test_dijkstra_100_nodes_under_500ms_nfr(self) -> None:
        res = self.client.get("/api/route/benchmark?nodes=100")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["pathFound"])
        self.assertTrue(data["meetsNfrUnder500ms"])
        self.assertLess(data["computeTimeMs"], 500.0)

    def test_attack_detection_and_firewall_lifecycle(self) -> None:
        # Flood attack with auto-defense -> Critical alert + block rule
        res_flood = self.client.post("/api/attacks", json={
            "type": "flood",
            "sourceNode": {"id": "node-pc-3", "label": "PC-3", "ip": "192.168.1.13"},
            "targetNode": {"id": "node-srv-1", "label": "Server-1", "ip": "192.168.1.101"},
            "intensity": "high",
            "autoDefense": True,
        })
        self.assertEqual(res_flood.status_code, 201)
        flood_data = res_flood.get_json()
        self.assertTrue(flood_data["anomalyDetected"])
        self.assertEqual(flood_data["alert"]["severity"], "critical")
        self.assertEqual(flood_data["firewallRule"]["action"], "block")

        # Port scan with auto-defense -> Warning alert + rate-limit rule
        res_scan = self.client.post("/api/attacks", json={
            "type": "scan",
            "sourceNode": {"id": "node-pc-2", "label": "PC-2", "ip": "192.168.1.12"},
            "targetNode": {"id": "node-srv-2", "label": "Server-2", "ip": "192.168.1.102"},
            "intensity": "medium",
            "autoDefense": True,
        })
        self.assertEqual(res_scan.status_code, 201)
        scan_data = res_scan.get_json()
        self.assertTrue(scan_data["anomalyDetected"])
        self.assertEqual(scan_data["alert"]["severity"], "warning")
        self.assertEqual(scan_data["firewallRule"]["action"], "rate-limit")

        # Toggle & delete firewall rule
        rule_id = flood_data["firewallRule"]["rule_id"]
        res_patch = self.client.patch(f"/api/firewall/{rule_id}", json={"enabled": False})
        self.assertEqual(res_patch.status_code, 200)
        self.assertFalse(res_patch.get_json()["rule"]["enabled"])

        res_del = self.client.delete(f"/api/firewall/{rule_id}")
        self.assertEqual(res_del.status_code, 200)

    def test_sessions_logs_and_concurrent_requests_under_1s(self) -> None:
        res_sess = self.client.post("/api/sessions", json={"topologyName": "Office Network"})
        self.assertEqual(res_sess.status_code, 201)
        sess_id = res_sess.get_json()["session"]["session_id"]

        res_patch = self.client.patch(f"/api/sessions/{sess_id}", json={"status": "Paused"})
        self.assertEqual(res_patch.status_code, 200)
        self.assertEqual(res_patch.get_json()["session"]["status"], "Paused")

        # Concurrent route requests NFR (< 1 second)
        def call_route(_: int) -> float:
            client = self.app.test_client()
            t0 = time.perf_counter()
            r = client.post("/api/route", json={
                "topology": self.sample_topology,
                "source": "node-pc-1",
                "destination": "node-srv-1",
            })
            self.assertEqual(r.status_code, 200)
            return time.perf_counter() - t0

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            durations = list(pool.map(call_route, range(10)))

        self.assertLess(max(durations), 1.0)

    def test_bad_input_returns_400_and_security_headers(self) -> None:
        # Non-object JSON body -> 400 (not 500)
        res_list_body = self.client.post("/api/sessions", json=[1, 2, 3])
        self.assertEqual(res_list_body.status_code, 400)

        # Non-numeric link cost -> 400 (not 500)
        bad_cost_topo = copy.deepcopy(self.sample_topology)
        bad_cost_topo["links"][0]["cost"] = "not-a-number"
        res_bad_cost = self.client.post("/api/route", json={
            "topology": bad_cost_topo,
            "source": "node-pc-1",
            "destination": "node-srv-1",
        })
        self.assertEqual(res_bad_cost.status_code, 400)

        # Non-string sourceNode / observedRps -> 400 (not 500)
        res_bad_atk = self.client.post("/api/attacks", json={
            "type": "flood",
            "sourceNode": "bad",
            "targetNode": {"id": "node-srv-1"},
        })
        self.assertEqual(res_bad_atk.status_code, 400)

        res_bad_rps = self.client.post("/api/attacks", json={
            "type": "flood",
            "sourceNode": {"id": "node-pc-1"},
            "targetNode": {"id": "node-srv-1"},
            "observedRps": "high",
        })
        self.assertEqual(res_bad_rps.status_code, 400)

        # Non-integer priority -> 400 (not 500)
        res_bad_fw = self.client.post("/api/firewall", json={
            "targetNodeId": "node-pc-1",
            "priority": "urgent",
        })
        self.assertEqual(res_bad_fw.status_code, 400)

        # /data/store/ is blocked, /data/sample-topology.json is allowed, and no wildcard CORS
        res_store = self.client.get("/data/store/topologies.json")
        self.assertEqual(res_store.status_code, 403)
        self.assertIsNone(res_store.headers.get("Access-Control-Allow-Origin"))

        res_sample = self.client.get("/data/sample-topology.json")
        self.assertEqual(res_sample.status_code, 200)
        self.assertIsNone(res_sample.headers.get("Access-Control-Allow-Origin"))


if __name__ == "__main__":
    unittest.main()
