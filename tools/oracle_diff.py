#!/usr/bin/env python3
"""oracle_diff.py - diff two StockOracleProbe JSONL captures.

usage: python oracle_diff.py STOCK.jsonl TEST.jsonl [--all] [--out report.txt]
"""
import argparse
import json
import re
import sys
from collections import defaultdict

# MEMSTR token map (hex-encoded tokens live in the probe binary as t00..t31)
TOKENS = {
    "t00": "Phantom", "t01": "Ghost16", "t02": "Ghost.dylib", "t03": ".com.apple.cm",
    "t04": "com.phantom", "t05": "libsandy", "t06": "libSandy", "t07": "Phantom-Profile",
    "t08": "TweakInject", "t09": "libsubstrate", "t10": "Substrate", "t11": "ElleKit",
    "t12": "ellekit", "t13": "libhooker", "t14": "libblackjack", "t15": "___Crane_Containers",
    "t16": "___Phantom_Containers", "t17": ".jbroot", "t18": "/var/jb", "t19": "frida",
    "t20": "Frida", "t21": "CraneManager", "t22": "craneprefs", "t23": "ABPattern",
    "t24": "ShadowRuleset", "t25": "A-Bypass", "t26": "libjailbreak", "t27": "jailbreakd",
    "t28": "sileo", "t29": "Sileo", "t30": "/.file", "t31": "substrate",
}

LIST_KEYS = ("names", "ids", "entries", "suspicious", "keys", "argv", "envKeys",
             "dupNames", "dupHeaders", "paths")


def load(path):
    recs = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                r = json.loads(ln)
            except Exception:
                continue
            recs[(r.get("ph", "p0"), r.get("id", ""))] = r
    return recs


def sig(r):
    ret = r.get("ret", 0)
    err = r.get("err", 0)
    val = r.get("val", "")
    if isinstance(ret, (int, float)) and ret < 0:
        return "E%s" % err
    return str(val)


def list_diffs(a, b):
    out = []
    xa, xb = a.get("x") or {}, b.get("x") or {}
    for k in LIST_KEYS:
        la, lb = xa.get(k), xb.get(k)
        if isinstance(la, list) and isinstance(lb, list):
            sa, sb = set(map(str, la)), set(map(str, lb))
            added = sorted(sb - sa)
            removed = sorted(sa - sb)
            if added or removed:
                out.append((k, added, removed))
    return out


def fmt_vals(v, limit=4):
    if not isinstance(v, list):
        return str(v)
    if len(v) <= limit:
        return ", ".join(map(str, v))
    return ", ".join(map(str, v[:limit])) + " ... (+%d)" % (len(v) - limit)


REGION_NOISE = (
    r"^/(private/)?var/mobile/Containers/Data/Application/<UUID>/",
    r"^/private/var/db/analyticsd/",
    r"^/private/var/preferences/Logging/\.plist-cache\.",
    r"^/private/var/db/timezone/",
)


def _region_paths(rec):
    out = set()
    for s in ((rec.get("x") or {}).get("paths") or []):
        s = str(s)
        idx = s.rfind(" (x")
        out.add(s[:idx] if idx > 0 else s)
    return out


def region_check(rs, rt):
    """PROC|regionPaths: the region *count* and a few transient mappings (own
    dyld closure cache, analyticsd allowlist, plist-cache) vary between runs.
    A leak is a path present in test but not stock that is neither transient
    noise nor under an Apple system prefix."""
    la, lb = _region_paths(rs), _region_paths(rt)
    added = sorted(lb - la)
    susp = [p for p in added
            if not any(re.search(n, p) for n in REGION_NOISE) and not p.startswith(DYLD_BENIGN)]
    return (len(susp) > 0), susp


DYLD_BENIGN = ("/System/", "/usr/lib/", "/usr/share/", "/usr/libexec/",
               "/private/preboot/Cryptexes/", "/usr/standalone/")


def dyld_check(rs, rt):
    """Cross-device dyld image lists are not bit-identical even stock-vs-stock
    (different device state loads different system frameworks), so the whole-list
    digest must not be compared. A leak is:
      - apiMatch=0 (task_info copy disagrees with _dyld_* APIs), or
      - duplicate names / duplicate headers in the test list, or
      - names present in test but not stock that are NOT under Apple system prefixes.
    Returns (is_leak, suspicious_added, benign_added_count, note).
    """
    val_t = str(rt.get("val", ""))
    m = re.search(r"apiMatch=(\d+)", val_t)
    if m and m.group(1) != "1":
        return True, [], 0, "apiMatch!=1"
    x_t = rt.get("x") or {}
    dups = list(x_t.get("dupNames") or []) + list(x_t.get("dupHeaders") or [])
    g1 = re.search(r"dupNameGroups=(\d+)", val_t)
    g2 = re.search(r"dupGroups=(\d+)", val_t)
    if dups or (g1 and int(g1.group(1))) or (g2 and int(g2.group(1))):
        return True, dups, 0, "duplicates in image list"
    la = set(map(str, (rs.get("x") or {}).get("names") or []))
    lb = set(map(str, (rt.get("x") or {}).get("names") or []))
    added = sorted(lb - la)
    susp = [n for n in added if not n.startswith(DYLD_BENIGN)]
    benign = [n for n in added if n.startswith(DYLD_BENIGN)]
    return (len(susp) > 0), susp, len(benign), "loaded-image delta"


def diff(stock, test, show_all=False, out=sys.stdout, quarantine=None):
    phases = sorted({k[0] for k in stock} | {k[0] for k in test},
                    key=lambda p: {"p0": 0, "p5": 1, "p30": 2, "fg": 3, "bg": 4}.get(p, 9))
    grand = {"ok": 0, "leak": 0, "stock_only": 0, "test_only": 0, "adv": 0, "quarantined": 0}
    qres = [re.compile(p) for p in (quarantine or [])]

    for ph in phases:
        keys = {k for k in stock if k[0] == ph} | {k for k in test if k[0] == ph}
        ok = leak = stock_only = test_only = adv = quarantined = 0
        by_class = defaultdict(lambda: {"ok": 0, "leak": 0})
        leaks = []
        advs = []
        for k in sorted(keys, key=lambda x: x[1]):
            rs, rt = stock.get(k), test.get(k)
            cid = k[1]
            if qres and any(q.search(cid) for q in qres):
                quarantined += 1
                continue
            if rs is None:
                test_only += 1
                leaks.append((cid, "TEST-ONLY", "-", sig(rt), []))
                continue
            if rt is None:
                stock_only += 1
                leaks.append((cid, "STOCK-ONLY", sig(rs), "-", []))
                continue
            strict = bool(rs.get("s", 1)) and bool(rt.get("s", 1))
            ls = list_diffs(rs, rt)
            same = (sig(rs) == sig(rt)) and not ls
            cls = rt.get("cls") or rs.get("cls") or "?"
            if cid.startswith("DYLD|") and rs.get("s", 1) and rt.get("s", 1):
                is_leak, susp, nbenign, note = dyld_check(rs, rt)
                if not is_leak:
                    ok += 1
                    by_class[cls]["ok"] += 1
                    if nbenign or sig(rs) != sig(rt):
                        advs.append((cid, "dyld", fmt_vals(sig(rs)), fmt_vals(sig(rt)) + "  [ok: +%d system images]" % nbenign))
                    continue
                leak += 1
                by_class[cls]["leak"] += 1
                leaks.append((cid, "LEAK", fmt_vals(sig(rs)), fmt_vals(sig(rt)), [("names", susp, [])] if susp else []))
                continue
            if cid == "PROC|regionPaths" and rs.get("s", 1) and rt.get("s", 1):
                is_leak, susp = region_check(rs, rt)
                if not is_leak:
                    ok += 1
                    by_class[cls]["ok"] += 1
                    if sig(rs) != sig(rt):
                        advs.append((cid, "proc", fmt_vals(sig(rs)), fmt_vals(sig(rt)) + "  [ok: transient region noise]"))
                    continue
                leak += 1
                by_class[cls]["leak"] += 1
                leaks.append((cid, "LEAK", fmt_vals(sig(rs)), fmt_vals(sig(rt)), [("paths", susp, [])]))
                continue
            if same:
                ok += 1
                by_class[cls]["ok"] += 1
                continue
            if strict:
                leak += 1
                by_class[cls]["leak"] += 1
                leaks.append((cid, "LEAK", fmt_vals(sig(rs)), fmt_vals(sig(rt)), ls))
            else:
                adv += 1
                advs.append((cid, cls, fmt_vals(sig(rs)), fmt_vals(sig(rt))))

        print("=" * 78, file=out)
        print("PHASE %s: common=%d  ok=%d  LEAK=%d  stock_only=%d  test_only=%d  advisory_diff=%d  quarantined=%d"
              % (ph, len(keys), ok, leak, stock_only, test_only, adv, quarantined), file=out)
        print("-" * 78, file=out)
        for cls in sorted(by_class):
            c = by_class[cls]
            flag = "  <-- LEAKS" if c["leak"] else ""
            print("  %-10s ok=%-5d leak=%-4d%s" % (cls, c["ok"], c["leak"], flag), file=out)
        if leaks:
            print("\nLEAKS (%d):" % len(leaks), file=out)
            for cid, kind, sv, tv, ls in leaks:
                print("  [%s] %s" % (kind, cid), file=out)
                print("      stock: %s" % sv, file=out)
                print("      test : %s" % tv, file=out)
                for k, added, removed in ls:
                    print("      %s +%s" % (k, fmt_vals(added, 25)), file=out)
                    if removed:
                        print("      %s -%s" % (k, fmt_vals(removed, 25)), file=out)
        if advs and show_all:
            print("\nADVISORY DIFFS (%d, s=0 - context only):" % len(advs), file=out)
            for cid, cls, sv, tv in advs:
                print("  [%s] %s\n      stock: %s\n      test : %s" % (cls, cid, sv, tv), file=out)
        elif advs:
            print("\n(advisory diffs: %d - rerun with --all to list)" % len(advs), file=out)
        grand["ok"] += ok
        grand["leak"] += leak
        grand["stock_only"] += stock_only
        grand["test_only"] += test_only
        grand["adv"] += adv
        grand["quarantined"] += quarantined
        print("", file=out)

    # MEMSTR token delta table (informational)
    def mem_counts(recs):
        r = recs.get(("p0", "MEMSTR|scan"))
        return (r or {}).get("x") or {}

    ms, mt = mem_counts(stock), mem_counts(test)
    if ms or mt:
        rows = []
        for t in sorted(TOKENS):
            a, b = ms.get(t, 0), mt.get(t, 0)
            if a != b:
                rows.append((t, TOKENS[t], a, b))
        print("MEMSTR token count deltas (test - stock):", file=out)
        if not rows:
            print("  none", file=out)
        for t, name, a, b in rows:
            print("  %s %-24s stock=%-4d test=%-4d delta=%+d" % (t, name, a, b, b - a), file=out)
        print("", file=out)

    print("TOTAL: ok=%d LEAK=%d stock_only=%d test_only=%d advisory=%d quarantined=%d"
          % (grand["ok"], grand["leak"], grand["stock_only"], grand["test_only"], grand["adv"], grand["quarantined"]), file=out)
    return grand


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stock")
    ap.add_argument("test")
    ap.add_argument("--all", action="store_true", help="also list advisory (s=0) diffs")
    ap.add_argument("--out", help="write report to file")
    ap.add_argument("--quarantine", help="file of regexes (one per line) for ids to exclude from scoring")
    a = ap.parse_args()
    quarantine = []
    if a.quarantine:
        for ln in open(a.quarantine, encoding="utf-8"):
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                quarantine.append(ln)
    stock, test = load(a.stock), load(a.test)
    if not stock or not test:
        print("empty capture: stock=%d test=%d" % (len(stock), len(test)), file=sys.stderr)
    fh = open(a.out, "w", encoding="utf-8") if a.out else sys.stdout
    try:
        g = diff(stock, test, show_all=a.all, out=fh, quarantine=quarantine)
    finally:
        if a.out:
            fh.close()
            print("report written to %s" % a.out)
    sys.exit(0 if (g["leak"] == 0 and g["stock_only"] == 0 and g["test_only"] == 0) else 2)


if __name__ == "__main__":
    main()
