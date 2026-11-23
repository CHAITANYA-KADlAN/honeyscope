"""Campaign clustering: sessions whose (normalized) command sets overlap are merged, so one extra command no longer splits a campaign."""
from __future__ import annotations

import hashlib


def jaccard(a: frozenset, b: frozenset) -> float:
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def cluster_sessions(seqs: dict, threshold: float = 0.6) -> dict:
    """seqs: {session_id: [normalized commands]} -> {session_id: 'CAMP-XXXXXXXX'} (sessions without commands are omitted)."""
    groups: dict = {}
    for sid, cmds in seqs.items():
        if cmds:
            groups.setdefault(frozenset(cmds), []).append(sid)
    keys = list(groups)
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
    for idxs in members.values():
        rep = max(idxs, key=lambda i: len(groups[keys[i]]))  # most common variant names the campaign
        cid = "CAMP-" + hashlib.md5("\n".join(sorted(keys[rep])).encode()).hexdigest()[:8].upper()
        for i in idxs:
            for sid in groups[keys[i]]:
                out[sid] = cid
    return out
