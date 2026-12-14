"""
claudediff matcher — BinDiff-style function matching between two versions of a
binary, using version-stable semantic anchors plus call-graph propagation.

Input: two export JSONs produced by `claudediff export` (ida_export.py), each:
    {"imagebase": int, "funcs": {"0x<ea>": {size, ninsn, name, callees:[...],
                                            refs:[...], strs:[...], prologue:hex}}}
Output: {"0x<old_ea>": {"new": "0x<new_ea>", "conf": float, "via": str}, ...}

Design goal: PRECISION over recall. A wrong match in a binary patch can crash the
target, so a pair is only emitted when a clear, unambiguous winner exists.
"""
from __future__ import annotations
import json


def _load(path):
    d = json.load(open(path))
    funcs = {}
    for k, v in d["funcs"].items():
        ea = int(k, 16)
        funcs[ea] = {
            "size": v.get("size", 0),
            "ninsn": v.get("ninsn", 0),
            "name": v.get("name", ""),
            "callees": [int(c, 16) for c in v.get("callees", [])],
            "refs": frozenset(v.get("refs", [])),
            "strs": frozenset(v.get("strs", [])),
            "prologue": bytes.fromhex(v.get("prologue", "")),
        }
    return funcs


def _auto_name(n):
    return (not n) or any(n.startswith(p) for p in (
        "sub_", "loc_", "unk_", "nullsub_", "j_", "def_"))


def _prologue_sim(a: bytes, b: bytes) -> float:
    if not a or not b:
        return 0.0
    n = min(len(a), len(b))
    same = sum(1 for i in range(n) if a[i] == b[i])
    return same / max(len(a), len(b))


def _secondary(fa, fb) -> float:
    """Heuristic similarity in [0,1], normalized over the signals available for
    this pair (so an anchorless leaf with identical structure still scores ~1)."""
    num = den = 0.0

    def add(weight, present, sim):
        nonlocal num, den
        if present:
            num += weight * sim
            den += weight

    sa, sb = fa["size"], fb["size"]
    add(0.30, sa and sb, (1 - abs(sa - sb) / max(sa, sb)) if sa and sb else 0)
    ia, ib = fa["ninsn"], fb["ninsn"]
    add(0.25, ia and ib, (1 - abs(ia - ib) / max(ia, ib)) if ia and ib else 0)
    pa, pb = fa["prologue"], fb["prologue"]
    add(0.30, pa and pb, _prologue_sim(pa, pb))
    ra, rb = fa["refs"], fb["refs"]
    add(0.09, ra or rb, len(ra & rb) / max(1, len(ra | rb)))
    ta, tb = fa["strs"], fb["strs"]
    add(0.06, ta or tb, len(ta & tb) / max(1, len(ta | tb)))

    return (num / den) if den else 0.0


class Matcher:
    def __init__(self, old_json, new_json):
        self.old = _load(old_json)
        self.new = _load(new_json)
        self.m = {}          # old_ea -> (new_ea, conf, via)
        self.used_new = set()

    def _add(self, oe, ne, conf, via):
        if oe in self.m or ne in self.used_new:
            return False
        self.m[oe] = (ne, conf, via)
        self.used_new.add(ne)
        return True

    # ---- anchor passes -------------------------------------------------
    def _by_name(self):
        new_by_name = {}
        for ne, f in self.new.items():
            if not _auto_name(f["name"]):
                new_by_name.setdefault(f["name"], []).append(ne)
        for oe, f in self.old.items():
            if _auto_name(f["name"]):
                continue
            cand = new_by_name.get(f["name"])
            if cand and len(cand) == 1:
                self._add(oe, cand[0], 1.0, "name")

    def _by_fingerprint(self):
        """Unique (strs|refs) fingerprint shared across both binaries."""
        def fp(f):
            return (f["strs"], f["refs"])
        old_fp, new_fp = {}, {}
        for oe, f in self.old.items():
            if f["strs"] or len(f["refs"]) >= 2:
                old_fp.setdefault(fp(f), []).append(oe)
        for ne, f in self.new.items():
            if f["strs"] or len(f["refs"]) >= 2:
                new_fp.setdefault(fp(f), []).append(ne)
        for key, oes in old_fp.items():
            nes = new_fp.get(key)
            if oes and nes and len(oes) == 1 and len(nes) == 1:
                self._add(oes[0], nes[0], 0.98, "anchor")

    def _build_callers(self):
        self.old_callers, self.new_callers = {}, {}
        for e, f in self.old.items():
            for c in f["callees"]:
                self.old_callers.setdefault(c, []).append(e)
        for e, f in self.new.items():
            for c in f["callees"]:
                self.new_callers.setdefault(c, []).append(e)

    CAP = 48  # propagation only disambiguates small, localized candidate sets;
              # a widely-called helper has thousands of callers and no useful signal

    def _match_set(self, oset, nset, min_conf, margin):
        """Greedily match two small candidate sets by secondary score, accepting
        a pair only when it is an unambiguous mutual winner. Returns #added."""
        oset = [o for o in oset if o in self.old and o not in self.m]
        nset = [n for n in nset if n in self.new and n not in self.used_new]
        if not oset or not nset or len(oset) > self.CAP or len(nset) > self.CAP:
            return 0
        added = 0
        for o in list(oset):
            scored = sorted(((_secondary(self.old[o], self.new[n]), n) for n in nset),
                            reverse=True)
            if not scored:
                continue
            best, bn = scored[0]
            second = scored[1][0] if len(scored) > 1 else 0.0
            if best < min_conf or (best - second) < margin:
                continue
            # symmetry: o must also be bn's clear best among the old candidates
            rev = sorted(((_secondary(self.old[x], self.new[bn]), x) for x in oset),
                         reverse=True)
            if rev[0][1] != o or (rev[0][0] - (rev[1][0] if len(rev) > 1 else 0.0)) < margin:
                continue
            if self._add(o, bn, round(best, 3), "prop"):
                nset.remove(bn)
                added += 1
        return added

    # ---- propagation (bidirectional, to convergence) ------------------
    def _propagate(self, min_conf=0.82, margin=0.12, rounds=40):
        for _ in range(rounds):
            changed = 0
            for oe, ne in [(o, v[0]) for o, v in self.m.items()]:
                of, nf = self.old.get(oe), self.new.get(ne)
                if not of or not nf:
                    continue
                changed += self._match_set(of["callees"], nf["callees"], min_conf, margin)
                changed += self._match_set(self.old_callers.get(oe, []),
                                           self.new_callers.get(ne, []), min_conf, margin)
            if not changed:
                break

    def run(self):
        self._build_callers()
        self._by_name()
        self._by_fingerprint()
        self._propagate()
        return self

    def map(self):
        return {"0x%x" % oe: {"new": "0x%x" % ne, "conf": c, "via": v}
                for oe, (ne, c, v) in sorted(self.m.items())}

    def stats(self):
        from collections import Counter
        c = Counter(v for _, (_, _, v) in self.m.items())
        return {"old_funcs": len(self.old), "new_funcs": len(self.new),
                "matched": len(self.m), "by": dict(c)}


def match_files(old_json, new_json):
    return Matcher(old_json, new_json).run()
