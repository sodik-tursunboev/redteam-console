"""Attack-path finding over the AD graph. Pure: operates on edge tuples.

Shortest directed path from an OWNED principal to any HIGH-VALUE target, by
breadth-first search (so the first target reached is the fewest hops). One path
per owned source that can reach a target.
# ponytail: BFS in Python over an in-memory adjacency map. The AD graphs here
#           are small; reach for a graph DB only if that stops being true.
"""
from __future__ import annotations

from collections import deque


# Rights that lead nowhere alone: reading secrets out of the domain takes GetChanges AND
# GetChangesAll, which the parser turns into one DCSync edge. Many sync accounts hold just the first.
NOT_A_STEP = {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet"}


def find_paths(edges: list[tuple[str, str, str]], sources, targets,
               max_depth: int = 6) -> list[dict]:
    """edges: (src, dst, etype). Returns [{"path": [node, edge, node, ...], "length": hops}].

    One shortest path per (source, reachable high-value target), so distinct
    techniques (ACL, session, RBCD, DCSync, ADCS) surface as separate paths.
    Sorted shortest-first.
    """
    adj: dict[str, list[tuple[str, str]]] = {}
    back: dict[str, list[str]] = {}
    for src, dst, etype in edges:
        if etype not in NOT_A_STEP:
            adj.setdefault(src, []).append((dst, etype))
            back.setdefault(dst, []).append(src)

    targets = set(targets)
    left = {t: 0 for t in targets}      # hops from a node to its nearest target: no point going elsewhere
    q = deque(targets)
    while q:
        node = q.popleft()
        for prev in back.get(node, []):
            if prev not in left:
                left[prev] = left[node] + 1
                q.append(prev)

    # After a domain dump thousands of accounts are owned, most with the same groups: those share one search.
    tails: dict[tuple, list[dict]] = {}
    results: list[dict] = []
    for start in sources:
        if start in targets or start not in left:
            continue
        key = tuple(adj.get(start, ()))
        if key in tails:
            results += [{"path": [start] + r["path"][1:], "length": r["length"]} for r in tails[key]]
            continue
        found = tails[key] = []
        q = deque([(start, [start], 0)])
        visited = {start}       # BFS: first visit to a node is its shortest path from start
        while q:
            node, path, depth = q.popleft()
            if depth and node in targets:
                found.append({"path": path, "length": depth})
            if depth >= max_depth:
                continue
            for nxt, etype in adj.get(node, []):
                if nxt in visited or depth + 1 + left.get(nxt, max_depth) > max_depth:
                    continue
                visited.add(nxt)
                q.append((nxt, path + [etype, nxt], depth + 1))
        results += found

    results.sort(key=lambda r: r["length"])
    return results
