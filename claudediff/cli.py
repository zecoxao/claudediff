"""claudediff command-line interface."""
from __future__ import annotations
import argparse, json, os, subprocess, sys
from .matcher import Matcher

HERE = os.path.dirname(os.path.abspath(__file__))
IDA_EXPORT = os.path.join(HERE, "ida_export.py")


def _find_idat(explicit):
    if explicit:
        return explicit
    env = os.environ.get("IDAT")
    if env:
        return env
    for c in (r"C:/idapro/idat.exe", r"C:/idapro/idat64.exe",
              "/opt/idapro/idat", "/opt/ida/idat64",
              os.path.expanduser("~/idapro/idat")):
        if os.path.exists(c):
            return c
    return "idat"


def cmd_export(a):
    idat = _find_idat(a.idat)
    out = os.path.abspath(a.out)
    db = os.path.abspath(a.database)
    # idat -A (autonomous) -S"script arg" db ; the script calls qexit()
    cmd = [idat, "-A", '-S%s %s' % (IDA_EXPORT, out), db]
    print("claudediff: running", idat, "on", db)
    r = subprocess.run(cmd)
    if not os.path.exists(out):
        print("claudediff: export failed (no output). idat rc=%s" % r.returncode,
              file=sys.stderr)
        return 1
    n = len(json.load(open(out)).get("funcs", {}))
    print("claudediff: exported %d functions -> %s" % (n, out))
    return 0


def cmd_match(a):
    m = Matcher(a.old, a.new).run()
    json.dump(m.map(), open(a.out, "w"), indent=0)
    s = m.stats()
    print("claudediff: %d/%d old functions matched" % (s["matched"], s["old_funcs"]))
    print("  by method:", s["by"])
    print("  wrote", a.out)
    return 0


def cmd_lookup(a):
    mp = json.load(open(a.map))
    key = a.addr if a.addr.startswith("0x") else hex(int(a.addr, 0))
    hit = mp.get(key) or mp.get("0x%x" % int(a.addr, 0))
    if not hit:
        print("claudediff: %s not matched" % key)
        return 2
    print("%s -> %s  (conf %s, via %s)" % (key, hit["new"], hit["conf"], hit["via"]))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="claudediff",
        description="BinDiff-style function matcher for two versions of a binary, "
                    "via IDA-exported semantic anchors + call-graph propagation.")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("export", help="run IDA headless to export function anchors")
    e.add_argument("database", help="IDA database (.i64/.idb) or binary")
    e.add_argument("-o", "--out", required=True, help="output JSON")
    e.add_argument("--idat", help="path to idat(.exe); else $IDAT / autodetect")
    e.set_defaults(fn=cmd_export)

    m = sub.add_parser("match", help="match two export JSONs -> address map")
    m.add_argument("old"); m.add_argument("new")
    m.add_argument("-o", "--out", required=True, help="output map JSON")
    m.set_defaults(fn=cmd_match)

    l = sub.add_parser("lookup", help="map a single old address through a map")
    l.add_argument("map"); l.add_argument("addr")
    l.set_defaults(fn=cmd_lookup)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
