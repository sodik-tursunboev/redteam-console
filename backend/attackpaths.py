"""Attack-path finding over the AD graph. Pure: operates on edge tuples.

Shortest directed path from an OWNED principal to any HIGH-VALUE target, by
breadth-first search (so the first target reached is the fewest hops). One path
per owned source that can reach a target.
# ponytail: BFS in Python over an in-memory adjacency map. The AD graphs here
#           are small; reach for a graph DB only if that stops being true.
"""
from __future__ import annotations

from collections import deque


def find_paths(edges: list[tuple[str, str, str]], sources, targets,
               max_depth: int = 6) -> list[dict]:
    """edges: (src, dst, etype). Returns [{"path": [node, edge, node, ...], "length": hops}].

    One shortest path per (source, reachable high-value target), so distinct
    techniques (ACL, session, RBCD, DCSync, ADCS) surface as separate paths.
    Sorted shortest-first.
    """
    adj: dict[str, list[tuple[str, str]]] = {}
    for src, dst, etype in edges:
        adj.setdefault(src, []).append((dst, etype))

    targets = set(targets)
    results: list[dict] = []
    for start in sources:
        if start in targets:
            continue
        q = deque([(start, [start], 0)])
        visited = {start}       # BFS: first visit to a node is its shortest path from start
        while q:
            node, path, depth = q.popleft()
            if depth and node in targets:
                results.append({"path": path, "length": depth})
            if depth >= max_depth:
                continue
            for nxt, etype in adj.get(node, []):
                if nxt in visited:
                    continue
                visited.add(nxt)
                q.append((nxt, path + [etype, nxt], depth + 1))

    results.sort(key=lambda r: r["length"])
    return results
