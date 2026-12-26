"""
NetShield Sim - NetworkX Routing Engine
Builds an undirected weighted graph of active nodes and up links using NetworkX,
computes shortest paths via Dijkstra's algorithm, and returns step-by-step details.
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Optional

import networkx as nx


def build_network_graph(nodes: List[Dict[str, Any]], links: List[Dict[str, Any]]) -> nx.Graph:
    """Builds a NetworkX Graph containing only online nodes and active ('up') links."""
    graph = nx.Graph()
    online_ids = set()

    for node in nodes:
        if node.get("status") != "disabled":
            node_id = node["id"]
            online_ids.add(node_id)
            graph.add_node(
                node_id,
                label=node.get("label", node_id),
                type=node.get("type", "pc"),
                ip=node.get("ip", ""),
                blocked=bool(node.get("blocked", False)),
            )

    for link in links:
        if link.get("status") == "down":
            continue
        src = link.get("source")
        dst = link.get("target")
        if src not in online_ids or dst not in online_ids or src == dst:
            continue
        cost = max(1.0, float(link.get("cost") or 1))
        bandwidth = float(link.get("bandwidth") or 100)
        graph.add_edge(
            src,
            dst,
            id=link.get("id", f"{src}-{dst}"),
            cost=cost,
            bandwidth=bandwidth,
        )

    return graph


def compute_shortest_path(
    nodes: List[Dict[str, Any]],
    links: List[Dict[str, Any]],
    source_id: str,
    target_id: str,
) -> Optional[Dict[str, Any]]:
    """
    Computes the lowest-cost path between source_id and target_id using NetworkX Dijkstra.
    Returns path, linkIds, totalCost, hops, stepDetails, and computation time in ms.
    """
    if not source_id or not target_id or source_id == target_id:
        return None

    start_time = time.perf_counter()
    graph = build_network_graph(nodes, links)

    if source_id not in graph or target_id not in graph:
        return None

    try:
        # NetworkX single-source Dijkstra gives both distances and paths for step details
        distances, paths = nx.single_source_dijkstra(graph, source=source_id, weight="cost")
    except nx.NetworkXError:
        return None

    if target_id not in paths:
        return None

    path = paths[target_id]
    total_cost = distances[target_id]
    # Keep integer cost cleanly when all edge weights are whole numbers
    if isinstance(total_cost, float) and total_cost.is_integer():
        total_cost = int(total_cost)

    link_ids = []
    for idx in range(len(path) - 1):
        edge_data = graph.get_edge_data(path[idx], path[idx + 1]) or {}
        link_ids.append(edge_data.get("id", f"{path[idx]}-{path[idx + 1]}"))

    # Build step-by-step settled order sorted by Dijkstra distance
    step_details = []
    for node_id, dist in sorted(distances.items(), key=lambda kv: kv[1]):
        node_path = paths[node_id]
        predecessor = node_path[-2] if len(node_path) >= 2 else None
        clean_dist = int(dist) if isinstance(dist, float) and dist.is_integer() else round(dist, 2)
        step_details.append({
            "node": node_id,
            "distance": clean_dist,
            "predecessor": predecessor,
        })
        if node_id == target_id:
            break

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 3)

    return {
        "path": path,
        "linkIds": link_ids,
        "totalCost": total_cost,
        "hops": len(path) - 1,
        "stepDetails": step_details,
        "engine": "networkx-dijkstra",
        "computeTimeMs": elapsed_ms,
    }


def benchmark_dijkstra(node_count: int = 100, edge_probability: float = 0.08, seed: int = 42) -> Dict[str, Any]:
    """Benchmarks NetworkX Dijkstra on a random graph to verify the <500ms NFR."""
    rng = random.Random(seed)
    nodes = [{"id": f"bench-{i}", "label": f"N-{i}", "type": "router", "status": "online"} for i in range(node_count)]
    links = []
    edge_idx = 0
    # Guarantee connectivity via a spanning chain first
    for i in range(node_count - 1):
        links.append({
            "id": f"link-{edge_idx}",
            "source": f"bench-{i}",
            "target": f"bench-{i + 1}",
            "cost": rng.randint(1, 10),
            "status": "up",
        })
        edge_idx += 1

    for i in range(node_count):
        for j in range(i + 2, node_count):
            if rng.random() < edge_probability:
                links.append({
                    "id": f"link-{edge_idx}",
                    "source": f"bench-{i}",
                    "target": f"bench-{j}",
                    "cost": rng.randint(1, 10),
                    "status": "up",
                })
                edge_idx += 1

    start = time.perf_counter()
    route = compute_shortest_path(nodes, links, "bench-0", f"bench-{node_count - 1}")
    total_ms = round((time.perf_counter() - start) * 1000, 3)

    return {
        "nodeCount": node_count,
        "edgeCount": len(links),
        "computeTimeMs": total_ms,
        "meetsNfrUnder500ms": total_ms < 500.0,
        "pathFound": route is not None,
        "hops": route["hops"] if route else None,
        "totalCost": route["totalCost"] if route else None,
    }
