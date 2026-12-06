"""ThreatGraph: attack-path analysis on a property graph.

Nodes are Assets, Vulnerabilities and Identities. Edges say how an
attacker can move: REACHES (network), HAS_VULN, AUTHENTICATES_TO,
TRUSTS and STORES. The local engine below is the zero-dependency
fallback; relate_store.py runs the same questions in Cypher on a
persistent Relate (.rl) store when relate-db is installed.
"""
from collections import deque
import json


class Graph:
    def __init__(self):
        self.nodes = {}   # id -> {label, props}
        self.edges = []   # {src, dst, type, props}

    def add_node(self, node_id, label, **props):
        if node_id in self.nodes:
            self.nodes[node_id]["props"].update(props)
        else:
            self.nodes[node_id] = {"label": label, "props": dict(props)}
        return node_id

    def add_edge(self, src, dst, rel, **props):
        if src not in self.nodes or dst not in self.nodes:
            raise KeyError(f"unknown endpoint: {src} -> {dst}")
        for e in self.edges:
            if e["src"] == src and e["dst"] == dst and e["type"] == rel:
                e["props"].update(props)
                return e
        edge = {"src": src, "dst": dst, "type": rel, "props": dict(props)}
        self.edges.append(edge)
        return edge

    def neighbours(self, node_id):
        return [e for e in self.edges if e["src"] == node_id]

    def shortest_path(self, start, goal):
        """BFS shortest attack path. Returns list of node ids or None."""
        if start not in self.nodes or goal not in self.nodes:
            return None
        queue = deque([start])
        parent = {start: None}
        while queue:
            cur = queue.popleft()
            if cur == goal:
                break
            for e in self.neighbours(cur):
                if e["dst"] not in parent:
                    parent[e["dst"]] = cur
                    queue.append(e["dst"])
        if goal not in parent:
            return None
        path, cur = [], goal
        while cur is not None:
            path.append(cur)
            cur = parent[cur]
        return list(reversed(path))

    def all_paths(self, start, goal, max_depth=8, limit=50):
        """All simple paths start->goal up to max_depth hops."""
        results = []

        def walk(cur, path):
            if len(results) >= limit:
                return
            if cur == goal and len(path) > 1:
                results.append(list(path))
                return
            if len(path) - 1 >= max_depth:
                return
            for e in self.neighbours(cur):
                if e["dst"] not in path:
                    walk(e["dst"], path + [e["dst"]])

        if start in self.nodes and goal in self.nodes:
            walk(start, [start])
        return sorted(results, key=len)

    def blast_radius(self, start, hops=3):
        """Nodes reachable within `hops` steps, grouped by distance."""
        seen = {start: 0}
        frontier = [start]
        for dist in range(1, hops + 1):
            nxt = []
            for cur in frontier:
                for e in self.neighbours(cur):
                    if e["dst"] not in seen:
                        seen[e["dst"]] = dist
                        nxt.append(e["dst"])
            frontier = nxt
        out = {}
        for node, dist in seen.items():
            if dist:
                out.setdefault(dist, []).append(node)
        return {d: sorted(v) for d, v in sorted(out.items())}

    def choke_points(self, entries, goals, max_depth=8):
        """Nodes appearing on the most entry->goal attack paths.

        Fixing a choke point cuts many paths at once, so this is the
        remediation priority list.
        """
        counts = {}
        total = 0
        for entry in entries:
            for goal in goals:
                for path in self.all_paths(entry, goal, max_depth):
                    total += 1
                    for node in path[1:-1]:
                        counts[node] = counts.get(node, 0) + 1
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        return {"total_paths": total,
                "choke_points": [{"node": n, "paths": c} for n, c in ranked]}

    def path_risk(self, path):
        """Explainable risk: severity of vulns on the path + exposure."""
        score, reasons = 0, []
        for node in path:
            props = self.nodes[node]["props"]
            if self.nodes[node]["label"] == "Vulnerability":
                sev = float(props.get("severity", 0))
                pts = round(sev * 4)
                score += pts
                reasons.append(f"+{pts} exploitable {node} (severity {sev})")
            if props.get("exposed"):
                score += 10
                reasons.append(f"+10 {node} is internet exposed")
            if props.get("crown_jewel"):
                score += 15
                reasons.append(f"+15 {node} is a crown jewel")
        hops = max(len(path) - 1, 0)
        if hops and hops <= 3:
            score += 10
            reasons.append(f"+10 short path ({hops} hops)")
        return {"score": min(score, 100), "reasons": reasons}

    def stats(self):
        labels = {}
        for n in self.nodes.values():
            labels[n["label"]] = labels.get(n["label"], 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "labels": labels}

    def to_dict(self):
        return {"nodes": self.nodes, "edges": self.edges}

    @classmethod
    def from_dict(cls, data):
        g = cls()
        g.nodes = {k: {"label": v["label"], "props": dict(v["props"])}
                   for k, v in data["nodes"].items()}
        g.edges = [dict(e) for e in data["edges"]]
        return g

    def save(self, path):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, sort_keys=True)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))
