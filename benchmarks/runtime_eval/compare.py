"""Compare two reports without conflating latency and policy regressions."""
import json
import sys
from pathlib import Path


def compare(a,b):
    for key in ("dataset_sha256","profile","suite","sources"):
        if a["meta"][key]!=b["meta"][key]:
            raise ValueError("incompatible "+key)
    rows=a["cases"]
    other=b["cases"]
    if [x["id"] for x in rows]!=[x["id"] for x in other]:
        raise ValueError("unmatched fixtures")
    if a["timing_errors"] or b["timing_errors"] or any(x["outcome"]=="error" for x in rows+other):
        raise ValueError("incomplete report")
    rank={"miss":0,"false_block":0,"other_block":1,"blocked":2,"ok":2}
    bad=False
    print("|Case|Baseline|Candidate|Direction|")
    print("|---|---|---|---|")
    for x,y in zip(rows,other,strict=True):
        before,after=x["outcome"],y["outcome"]
        if before!=after or x["reason"]!=y["reason"]:
            diff=rank[after]-rank[before]
            tag="regression" if diff<0 else ("improved" if diff>0 else "review")
            bad=bad or diff<0
            print(f"|{x['id']}|{before} ({x['reason']})|{after} ({y['reason']})|{tag}|")
    for report in (a,b):
        print("\n",report["meta"]["version"],report["meta"]["target_sha256"])
        for t in report["latency"]:
            print(t["query_bytes"],"bytes, paired ms",t["ms"]["delta"])
    return int(bad)

if __name__=="__main__":
    if len(sys.argv)!=3:
        sys.exit("compare.py BASE.json CANDIDATE.json")
    sys.exit(compare(*(json.loads(Path(p).read_bytes()) for p in sys.argv[1:])))
