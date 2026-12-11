"""Dependency graph analysis: paths, fan-in and blast radius."""

from __future__ import annotations

from collections import defaultdict, deque

ROOT = "root"


def build_maps(edges: list[tuple[str, str]]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    children: dict[str, set[str]] = defaultdict(set)
    parents: dict[str, set[str]] = defaultdict(set)
    for parent, child in edges:
        children[parent].add(child)
        parents[child].add(parent)
    return children, parents


def shortest_path(paths_from_root: dict[str, list[str]], target: str) -> list[str]:
    return paths_from_root.get(target, [])


def paths_from_root(edges: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Breadth-first shortest path root -> node, expressed as package names later."""
    children, _parents = build_maps(edges)
    paths: dict[str, list[str]] = {ROOT: [ROOT]}
    queue: deque[str] = deque([ROOT])
    while queue:
        current = queue.popleft()
        for child in sorted(children.get(current, ())):
            if child in paths:
                continue
            paths[child] = paths[current] + [child]
            queue.append(child)
    return paths


def fan_in(edges: list[tuple[str, str]]) -> dict[str, int]:
    """How many distinct packages depend on a node (ignoring the project root)."""
    _children, parents = build_maps(edges)
    return {node: len(related - {ROOT}) for node, related in parents.items()}


def top_level_reach(paths: dict[str, list[str]], target: str) -> bool:
    """True when a vulnerable node is reachable through a direct dependency."""
    path = paths.get(target) or []
    return len(path) >= 3  # root -> direct dependency -> ... -> target


def blast_radius(edges: list[tuple[str, str]], vulnerable: list[str]) -> dict[str, dict]:
    """Map vulnerable node -> ancestors (everything that would inherit the risk)."""
    _children, parents = build_maps(edges)
    result: dict[str, dict] = {}
    for node in vulnerable:
        seen: set[str] = set()
        queue: deque[str] = deque(parents.get(node, ()))
        while queue:
            current = queue.popleft()
            if current in seen or current == ROOT:
                continue
            seen.add(current)
            for parent in parents.get(current, ()):
                if parent not in seen:
                    queue.append(parent)
        result[node] = {"ancestors": sorted(seen), "count": len(seen)}
    return result


def graph_payload(edges: list[tuple[str, str]], nodes: list[dict], paths: dict[str, list[str]]) -> dict:
    """Payload for the UI: nodes carry depth, fan-in and risk so layout stays client-side."""
    return {
        "nodes": nodes,
        "edges": [{"source": parent, "target": child} for parent, child in edges],
        "root": ROOT,
    }
