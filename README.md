# ThreatGraph

Attackers do not break in through one bug. They walk a path: an exposed
service, an unpatched vulnerability, a stolen identity, a trusted
server, and finally the database that matters. ThreatGraph models that
walk as a graph, so a defender can see every route to the crown jewel
and fix the choke points first.

Built for the Relate by Neo4j hackathon ("Context, Connected") by
Raihan Pratama, Politeknik Caltex Riau, Indonesia.

## Use case

A campus IT team asks: "If the VPN gateway or a staff inbox is
compromised, how does an attacker reach the student records database,
and what single fix cuts the most routes?" A flat asset list cannot
answer that. The answer lives in the relationships between assets,
vulnerabilities, and identities, which is exactly what a graph stores.

ThreatGraph answers three questions:

1. **Attack paths**: every simple route from an entry point (internet,
   staff inbox) to the crown jewel, shortest first, each with an
   explainable risk score.
2. **Choke points**: the nodes that appear on the most attack paths.
   Fixing one choke point cuts many paths at once, so this is the
   remediation priority list.
3. **Blast radius**: everything reachable within a few hops of a
   foothold, for incident scoping.

## How it uses Relate, and why

- **Mode: single file.** The graph lives in one persistent Relate store,
  `threatgraph/data/threatgraph.rl`, committed to the repo so judges can
  open and inspect the exact graph the demo uses.
- **Why Relate:** Relate is Neo4j's embedded graph database. It runs as
  a library inside the application, with no server to deploy and no
  signup, and it speaks Cypher. That fits a local security tool: clone
  the repo, run one command, and the graph is there. A client-server
  database would add deployment friction the use case does not need.
- **What connects to what:** `Asset`, `Vulnerability`, and `Identity`
  nodes joined by `REACHES`, `HAS_VULN`, `AUTHENTICATES_TO`, and
  `STORES` edges. Example walk:
  `internet -[:REACHES]-> web-portal -[:HAS_VULN]-> vuln-portal-sqli
  -[:REACHES]-> app-server -[:REACHES]-> student-db`.
- **Queries:** `threatgraph/cypher/queries.cypher` holds the core Cypher
  (shortest path, all paths, choke points, blast radius, crown jewels,
  exposed vulnerabilities). `threatgraph/cypher/seed.cypher` is the same
  seed the CLI writes.
- **Fallback:** the core also runs on a zero-dependency local engine
  (`threatgraph/graph.py`, JSON store) so the tool and its tests work
  even where `relate-db` cannot be installed. When Relate is present,
  the CLI cross-checks its shortest path against Cypher and reports
  `relate_agrees: true`.

Verified with `relate-db 1.5.0` on Python 3.12: seeding writes the
`.rl` store, and the Cypher shortest path matches the local engine.

## Setup and run

Prerequisites: Python 3.9+ (3.12 tested).

```bash
pip install -r threatgraph/requirements.txt   # relate-db, for the .rl store

python3 -m threatgraph.app seed          # seed JSON + Relate .rl store
python3 -m threatgraph.app report        # stats, paths, top choke points
python3 -m threatgraph.app paths --from internet --to student-db
python3 -m threatgraph.app choke         # remediation priority list
python3 -m threatgraph.app blast --from workstation
python3 -m threatgraph.app relate-check  # is the Relate backend live?
python3 -m unittest discover -s threatgraph/tests -v
```

## Demo results (synthetic seed network)

17 nodes (10 assets, 4 vulnerabilities, 3 identities), 19 edges,
5 attack paths from the two entry points to the student records DB.

- Shortest path: `internet -> web-portal -> vuln-portal-sqli ->
  app-server -> student-db` (4 hops, risk 69).
- Top choke points: `file-server`, `id-staff`, and `workstation` each
  sit on 4 of the 5 attack paths. Hardening the workstation and the
  staff identity cuts most routes before any database change.
- Tests: 21 tests. With `relate-db` installed all 21 pass, including a
  test that seeds a real `.rl` store and checks Cypher against the
  local engine. Without it, 20 pass and the Relate test skips.

All seed data is synthetic: invented hosts, vulnerability ids, and
identities. No real infrastructure, credentials, or personal data.

## AI disclosure

AI coding assistants were used to help write and test this project, as
the hackathon rules allow with disclosure. The problem framing, graph
model, and security analysis are the author's; every result above was
produced by running the code in this repo, and the test suite is the
evidence. No AI service is called at runtime: ThreatGraph is
deterministic graph analysis, and the "AI" in this entry is the
development assistance disclosed here, not a hidden model.

## Layout

```
threatgraph/
  app.py            CLI: seed / report / paths / choke / blast / relate-check
  graph.py          local graph engine (fallback, zero dependencies)
  relate_store.py   Relate backend: persistent .rl store + Cypher queries
  data_seed.py      synthetic seed network
  cypher/           seed.cypher + queries.cypher
  data/             threatgraph.rl (Relate store) + threatgraph.json
  tests/            21 unit tests
  submission-assets/ screenshots, demo video, pitch PDF
```
