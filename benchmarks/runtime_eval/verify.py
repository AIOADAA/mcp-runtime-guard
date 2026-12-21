"""Verify the supplied measurement artifacts offline; optional second run comparison."""
import json
import math
import sys
from pathlib import Path

from fixtures import corpus
from run import BASE, ROOT, check, digest, grade, markdown, summarize


def verify(d,target=BASE):
    r=json.loads((d/"report.json").read_bytes())
    meta=r["meta"]
    check(meta["target_sha256"]==digest(target),"target hash")
    check(meta["dataset_sha256"]==digest(ROOT/"cases.json"),"data hash")
    for n in ("fixtures.py","mock.py","run.py"):
        check(meta["sources"][n]==digest(ROOT/n),"source hash")
    rows=r["cases"]
    check(len(rows)==len(corpus()),"row count")
    for row,fixture in zip(rows,corpus(),strict=True):
        check(all(row[k]==fixture[k] for k in ("id","label","scope","family","side")),"row id")
        check(row["expected_reason"]==fixture["reason"],"label")
        check(row["observed"] in ("allow","block"),"action")
        check(grade(fixture,row["observed"],row["reason"])==row["outcome"],"grading")
        check(row["forwarded"]==(row["observed"]=="allow" or row["side"]=="server"),"trace")
    check(r["summary"]["all"]==summarize(rows),"counts")
    for group,data in r["summary"].items():
        if group!="all":
            key,value=group.split("/")
            check(data==summarize([x for x in rows if x[key]==value]),"group")
    check(not r["timing_errors"] and [t["query_bytes"] for t in r["latency"]]==[32,4096],"timings")
    for t in r["latency"]:
        pairs=t["raw_ns"]
        check(len(pairs)==t["pairs"],"sample size")
        for pair in pairs:
            check(pair["proxy"]>0 and pair["direct"]>0 and pair["delta"]==pair["proxy"]-pair["direct"],"delta")
        for k in ("proxy","direct","delta"):
            ordered=sorted(pair[k] for pair in pairs)
            for pct in (50,95,99):
                v=ordered[math.ceil(len(ordered)*pct/100)-1]
                check(round(v/1000000,6)==t["ms"][k]["p"+str(pct)],"percentile")
    check(markdown(r)==(d/"report.md").read_text(encoding="utf8"),"Markdown mismatch")
    print(d.name,"verified",len(rows),"cases")
    return rows

if __name__=="__main__":
    if len(sys.argv)>1:
        verify(Path(sys.argv[1]),Path(sys.argv[2]) if len(sys.argv)>2 else BASE)
    else:
        check(verify(ROOT/"evidence")==verify(ROOT/"repeat"),"different case outcomes")
        print("Functional results match across both runs. Latencies may differ.")
