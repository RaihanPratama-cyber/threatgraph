// ThreatGraph core queries (Cypher, Relate by Neo4j)

// 1. Shortest attack path from an entry point to the crown jewel
MATCH p = shortestPath((a {id:'internet'})-[*]->(b {id:'student-db'}))
RETURN [n IN nodes(p) | n.id] AS path, length(p) AS hops;

// 2. Every simple attack path (max 8 hops), shortest first
MATCH p = (a {id:'internet'})-[*1..8]->(b {id:'student-db'})
WHERE all(n IN nodes(p) WHERE single(m IN nodes(p) WHERE m = n))
RETURN [n IN nodes(p) | n.id] AS path ORDER BY length(p);

// 3. Choke points: nodes on the most entry-to-crown-jewel paths.
//    Fix these first; one fix cuts many paths at once.
MATCH p = (a)-[*1..8]->(b {id:'student-db'})
WHERE a.id IN ['internet', 'phish-inbox']
UNWIND nodes(p)[1..-1] AS mid
RETURN mid.id AS node, count(*) AS paths ORDER BY paths DESC;

// 4. Blast radius: everything reachable within 3 hops of a foothold
MATCH (a {id:'workstation'})-[*1..3]->(b)
RETURN DISTINCT b.id AS node;

// 5. Crown jewels and what can reach them
MATCH (n:Asset {crown_jewel:true}) RETURN n.id AS node;
MATCH (a)-[:REACHES|STORES]->(b {id:'student-db'})
RETURN a.id AS direct_predecessor;

// 6. Exploitable vulnerabilities on exposed assets
MATCH (a:Asset {exposed:true})-[:HAS_VULN]->(v:Vulnerability)
RETURN a.id AS asset, v.id AS vuln, v.severity AS severity
ORDER BY severity DESC;
