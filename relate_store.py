"""Relate backend: persistent single-file (.rl) graph store.

When relate-db is installed, ThreatGraph seeds the same graph into a
Relate store and answers attack-path questions with Cypher. Without
it, callers fall back to the local engine in graph.py. Relate is an
embedded graph database by Neo4j: no server, no signup, the graph
lives inside the application as one file judges can inspect.
"""
import os

QUERIES = {
    "shortest_path": (
        "MATCH p = shortestPath((a {id: $start})-[*]->(b {id: $goal})) "
        "RETURN [n IN nodes(p) | n.id] AS path, length(p) AS hops"),
    "all_paths": (
        "MATCH p = (a {id: $start})-[*1..8]->(b {id: $goal}) "
        "WHERE all(n IN nodes(p) WHERE single(m IN nodes(p) WHERE m = n)) "
        "RETURN [n IN nodes(p) | n.id] AS path ORDER BY length(p)"),
    "choke_points": (
        "MATCH p = (a)-[*1..8]->(b {id: $goal}) "
        "WHERE a.id IN $entries "
        "UNWIND nodes(p)[1..-1] AS mid "
        "RETURN mid.id AS node, count(*) AS paths ORDER BY paths DESC"),
    "blast_radius": (
        "MATCH (a {id: $start})-[*1..3]->(b) "
        "RETURN DISTINCT b.id AS node"),
    "crown_jewels": (
        "MATCH (n:Asset {crown_jewel: true}) RETURN n.id AS node"),
}


def relate_available():
    try:
        import relate  # noqa: F401
        return True
    except ImportError:
        return False


def relate_version():
    try:
        import relate
        return getattr(relate, "__version__", "unknown")
    except ImportError:
        return None


class RelateStore:
    """Seed + query a persistent Relate store from a local Graph."""

    def __init__(self, path):
        import relate
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.conn = relate.connect(path)

    def seed(self, graph):
        cur = self.conn.cursor()
        cur.execute("MATCH (n) DETACH DELETE n")
        for node_id, node in graph.nodes.items():
            props = dict(node["props"])
            props["id"] = node_id
            cur.execute(f"CREATE (n:{node['label']} $props)",
                        {"props": props})
        for e in graph.edges:
            cur.execute(
                "MATCH (a {id: $src}), (b {id: $dst}) "
                f"CREATE (a)-[r:{e['type']} $props]->(b)",
                {"src": e["src"], "dst": e["dst"], "props": e["props"]})
        if hasattr(self.conn, "commit"):
            self.conn.commit()
        return {"nodes": len(graph.nodes), "edges": len(graph.edges),
                "store": self.path}

    def query(self, name, **params):
        cur = self.conn.cursor()
        cur.execute(QUERIES[name], params)
        return cur.fetchall()

    def shortest_path(self, start, goal):
        rows = self.query("shortest_path", start=start, goal=goal)
        return rows[0]["path"] if rows else None

    def close(self):
        if hasattr(self.conn, "close"):
            self.conn.close()
