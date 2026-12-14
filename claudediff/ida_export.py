# IDAPython payload for `claudediff export`.
# Exports per-function anchors (callees, named refs, strings, prologue) to JSON.
# Invoked headless:  idat -A -S"ida_export.py <out.json>" <db.i64>
import json
import idautils, idaapi, idc, ida_funcs, ida_bytes, ida_name, ida_xref, ida_auto, ida_pro, ida_nalt

_AUTO = ("sub_", "loc_", "unk_", "byte_", "word_", "dword_", "qword_", "off_",
         "flt_", "dbl_", "asc_", "stru_", "jpt_", "def_", "nullsub_", "j_", "algn_")

def _named(n):
    return bool(n) and not any(n.startswith(p) for p in _AUTO)

def main():
    out = idc.ARGV[1] if len(idc.ARGV) > 1 else "export.json"
    ida_auto.auto_wait()
    funcs = {}
    for f in idautils.Functions():
        fn = ida_funcs.get_func(f)
        if not fn:
            continue
        size = fn.end_ea - fn.start_ea
        callees, refs, strs, ninsn = set(), set(), set(), 0
        for head in idautils.FuncItems(f):
            ninsn += 1
            for xr in idautils.XrefsFrom(head, 0):
                t = xr.to
                if xr.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                    tf = ida_funcs.get_func(t)
                    if tf:
                        callees.add(tf.start_ea)
                    nm = ida_name.get_name(t)
                    if _named(nm):
                        refs.add(nm)
                else:
                    fl = ida_bytes.get_flags(t)
                    if ida_bytes.is_strlit(fl):
                        s = ida_bytes.get_strlit_contents(t, -1, ida_nalt.STRTYPE_C)
                        if s:
                            strs.add(s.decode("latin1", "replace")[:64])
                    else:
                        nm = ida_name.get_name(t)
                        if _named(nm):
                            refs.add(nm)
        pro = ida_bytes.get_bytes(fn.start_ea, min(48, size)) or b""
        funcs["0x%x" % f] = {
            "size": size, "ninsn": ninsn,
            "name": ida_funcs.get_func_name(f) or "",
            "callees": ["0x%x" % c for c in sorted(callees)],
            "refs": sorted(refs), "strs": sorted(strs),
            "prologue": pro.hex(),
        }
    json.dump({"imagebase": idaapi.get_imagebase(), "funcs": funcs}, open(out, "w"))
    print("claudediff: exported %d functions -> %s" % (len(funcs), out))
    ida_pro.qexit(0)

main()
