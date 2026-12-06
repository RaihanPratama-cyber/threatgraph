"""ThreatGraph CLI.

  python3 -m threatgraph.app seed
  python3 -m threatgraph.app report
  python3 -m threatgraph.app paths --from internet --to student-db
  python3 -m threatgraph.app choke
  python3 -m threatgraph.app blast --from workstation
  python3 -m threatgraph.app relate-check
"""
import argparse
import json
import os
import sys

from .data_seed import ENTRIES, GOALS, build_seed
from .graph import Graph
from .relate_store import RelateStore, relate_available, relate_version

BASE = os.path.dirname(os.path.abspath(__file__))
JSON_STORE = os.path.join(BASE, "data", "threatgraph.json")
RL_STORE = os.path.join(BASE, "data", "threatgraph.rl")


def load_graph():
    if os.path.exists(JSON_STORE):
        return Graph.load(JSON_STORE)
    return build_seed()


def cmd_seed(_args):
    graph = build_seed()
    os.makedirs(os.path.dirname(JSON_STORE), exist_ok=True)
    graph.save(JSON_STORE)
    out = {"local_store": JSON_STORE, **graph.stats()}
    if relate_available():
        store = RelateStore(RL_STORE)
        out["relate"] = store.seed(graph)
        store.close()
    else:
        out["relate"] = "relate-db not installed; local engine only"
    print(json.dumps(out, indent=2))


def cmd_report(_args):
    graph = load_graph()
    choke = graph.choke_points(ENTRIES, GOALS)
    print(json.dumps({
        **graph.stats(),
        "entries": ENTRIES, "goals": GOALS,
        "attack_paths": choke["total_paths"],
        "top_choke_points": choke["choke_points"][:5],
    }, indent=2))


def cmd_paths(args):
    graph = load_graph()
    paths = graph.all_paths(args.start, args.goal)
    result = {"from": args.start, "to": args.goal,
              "shortest": graph.shortest_path(args.start, args.goal),
              "paths": [{"path": p, **graph.path_risk(p)} for p in paths]}
    if relate_available() and os.path.exists(RL_STORE):
        store = RelateStore(RL_STORE)
        result["relate_shortest"] = store.shortest_path(args.start, args.goal)
        result["relate_agrees"] = (
            result["relate_shortest"] == result["shortest"])
        store.close()
    print(json.dumps(result, indent=2))


def cmd_choke(_args):
    graph = load_graph()
    print(json.dumps(graph.choke_points(ENTRIES, GOALS), indent=2))


def cmd_blast(args):
    graph = load_graph()
    print(json.dumps({"from": args.start,
                      "blast_radius": graph.blast_radius(args.start)},
                     indent=2))


def cmd_relate_check(_args):
    print(json.dumps({
        "relate_db_installed": relate_available(),
        "version": relate_version(),
        "store": RL_STORE,
        "store_exists": os.path.exists(RL_STORE),
        "fallback": "local engine (graph.py + JSON) always available",
    }, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="threatgraph")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    sub.add_parser("report")
    p = sub.add_parser("paths")
    p.add_argument("--from", dest="start", default="internet")
    p.add_argument("--to", dest="goal", default="student-db")
    sub.add_parser("choke")
    p = sub.add_parser("blast")
    p.add_argument("--from", dest="start", default="workstation")
    sub.add_parser("relate-check")
    args = parser.parse_args(argv)
    {"seed": cmd_seed, "report": cmd_report, "paths": cmd_paths,
     "choke": cmd_choke, "blast": cmd_blast,
     "relate-check": cmd_relate_check}[args.cmd](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
