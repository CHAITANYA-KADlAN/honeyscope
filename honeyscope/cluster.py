"""Campaign clustering: sessions whose (normalized) command sets overlap are merged, so one extra command no longer splits a campaign."""
from __future__ import annotations

import hashlib


def jaccard(a: frozenset, b: frozenset) -> float:
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def cluster_sessions(seqs: dict, threshold: float = 0.6, max_unique: int = 3000) -> dict:
    """seqs: {session_id: [normalized commands]} -> {session_id: 'CAMP-XXXXXXXX'} (sessions without commands are omitted)."""
    groups: dict = {}
    for sid, cmds in seqs.items():
        if cmds:
            groups.setdefault(frozenset(cmds), []).append(sid)
    keys = sorted(groups, key=lambda k: -len(groups[k]))  # most common variants first
    extra = keys[max_unique:]  # DoS guard: only the most common variants are similarity-clustered
    keys = keys[:max_unique]
    parent = list(range(len(keys)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            if jaccard(keys[i], keys[j]) >= threshold:
                parent[find(j)] = find(i)
    members: dict = {}
    for i in range(len(keys)):
        members.setdefault(find(i), []).append(i)
    out = {}
    for k in extra:
        for sid in groups[k]:
            out[sid] = "CAMP-" + hashlib.md5("\n".join(sorted(k)).encode()).hexdigest()[:8].upper()
    for idxs in members.values():
        rep = max(idxs, key=lambda i: len(groups[keys[i]]))  # most common variant names the campaign
        cid = "CAMP-" + hashlib.md5("\n".join(sorted(keys[rep])).encode()).hexdigest()[:8].upper()
        for i in idxs:
            for sid in groups[keys[i]]:
                out[sid] = cid
    return out
