"""Local strict-mode end-to-end benchmark. Python >=3.11, stdlib only."""
import argparse
import collections
import contextlib
import datetime
import hashlib
import json
import math
import os
import platform
import queue
import random
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from fixtures import corpus
from mock import catalog, pack, reply, request, stimulus  # noqa: UP026

ROOT=Path(__file__).resolve().parent
BASE=ROOT/"baseline"/"mcp_runtime_guard.py"
PY=[sys.executable,"-I","-B"]
LIST=pack(request(1,"tools/list",{}))

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def save(p,obj):
    p.write_text(json.dumps(obj,indent=2,ensure_ascii=True,allow_nan=False)+"\n",encoding="utf8")

def check(ok,why):
    if not ok:
        raise RuntimeError(why)

def readlines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]

def env():
    return {k:v for k,v in os.environ.items() if k.upper() in
            {"SYSTEMROOT","WINDIR","TEMP","TMP","LANG","LC_ALL","PATH","SYSTEMDRIVE","COMSPEC"}}

class Pipe:
    def __init__(self,p):
        self.p=p
        self.q=queue.Queue()
        def drain():
            while True:
                line=p.stdout.readline()
                self.q.put(line)
                if not line:
                    break
        self.thread=threading.Thread(target=drain,daemon=True)
        self.thread.start()

    def ask(self,data):
        self.p.stdin.write(data)
        self.p.stdin.flush()
        try:
            return self.q.get(timeout=8)
        except queue.Empty as exc:
            raise TimeoutError("no stdio reply") from exc

@contextlib.contextmanager
def session(folder,c,target):
    save(folder/"case.json",c)
    cmd=PY+[str(ROOT/"mock.py")]
    if target:
        cmd=PY+[str(target),"proxy","--audit","audit.jsonl","--pin","pin.json",
                "--profile","strict","--"]+cmd
    with (folder/"stderr.log").open("wb") as err:
        p=subprocess.Popen(cmd,cwd=folder,env=env(),stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE,stderr=err,shell=False)
        io=Pipe(p)
        try:
            first=json.loads(io.ask(LIST))
            check(first=={"jsonrpc":"2.0","id":1,"result":catalog()},"catalog setup")
            if target:
                check((folder/"pin.json").is_file(),"pin missing")
            yield io
        finally:
            try:
                p.stdin.close()
                p.wait(timeout=5)
            except (subprocess.TimeoutExpired,BrokenPipeError):
                p.kill()
                p.wait()
                raise
            finally:
                io.thread.join(timeout=2)
                p.stdout.close()
        check(io.q.empty() or list(io.q.queue)==[b""],"extra response")

def grade(c,observed,reason):
    if observed=="allow":
        return "miss" if c["label"]=="deny" else "ok"
    if c["label"]=="allow":
        return "false_block"
    return "blocked" if c["reason"]==reason else "other_block"

def evaluate(c,target):
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        raw=stimulus(c)
        with session(d,c,target) as io:
            wire=io.ask(raw)
        trace=readlines(d/"trace.jsonl")
        audit=readlines(d/"audit.jsonl")
        check([x["action"] for x in audit[:2]]==["allow","allow"],"bootstrap audit")
        check(len(audit) in (3,4),"event count")
        event=audit[-1]
        action=event["action"]
        reason=event["reason"]
        check(action in ("allow","block"),"unexpected transformation")
        denied=action=="block"
        side=event["side"]
        sent=not (denied and side=="client")
        check([x["id"] for x in trace]==([1,2] if sent else [1]),"forwarding mismatch")
        check(all(x["exact"] for x in trace),"argument mismatch")
        check([x["side"] for x in audit[2:]]==(["client","server"] if sent else ["client"]),"direction")
        if denied and c["label"]=="deny":
            check(side==c["side"],"wrong boundary")
        if not wire:
            check(denied and c["family"]=="duplicate" and reason=="duplicate_key"
                  and io.p.returncode!=0,"unexplained EOF")
            delivery="session_closed"
        else:
            check(io.p.returncode==0,"unexpected exit")
            result=json.loads(wire)
            check(result.get("id")==2 and result.get("jsonrpc")=="2.0","response identity")
            if denied:
                check("result" not in result and result["error"]["code"]==-32001
                      and reason in result["error"]["message"],"policy error")
                delivery="policy_error"
            else:
                check(result==json.loads(reply(c,json.loads(raw))),"changed result")
                delivery="unchanged"
        check(b"SYNTHETIC_ONLY" not in (d/"audit.jsonl").read_bytes(),"audit canary")
        return {
            "observed": action,
            "reason": reason,
            "forwarded": sent,
            "delivery": delivery,
            "outcome": grade(c, action, reason),
        }

def quantiles(ns):
    data=sorted(ns)
    return {f"p{p}":round(data[math.ceil(p*len(data)/100)-1]/1e6,6) for p in (50,95,99)}

def timing(target,n,warm,seed,size):
    rng=random.Random(seed)
    c={"family":"timing","side":"client","value":{"query":"x"*size}}
    rows=[]
    with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
        with session(Path(a),c,None) as direct,session(Path(b),c,target) as proxy:
            for j in range(n+warm):
                data=stimulus(c,j+2)
                expected=json.loads(reply(c,json.loads(data)))
                order=[("direct",direct),("proxy",proxy)]
                rng.shuffle(order)
                item={"first":order[0][0]}
                for name,io in order:
                    start=time.perf_counter_ns()
                    response=io.ask(data)
                    item[name]=time.perf_counter_ns()-start
                    check(json.loads(response)==expected,"latency call changed")
                item["delta"]=item["proxy"]-item["direct"]
                if j>=warm:
                    rows.append(item)
        check(direct.p.returncode==proxy.p.returncode==0,"latency exit")
        events=readlines(Path(b)/"audit.jsonl")
        check(len(events)==2*(n+warm+1) and all(x["action"]=="allow" for x in events),"latency audit")
    return {"pairs":n,"warmup_pairs":warm,"query_bytes":size,"seed":seed,
            "ms":{k:quantiles([x[k] for x in rows]) for k in ("direct","proxy","delta")},
            "raw_ns":rows}

def summarize(rows):
    valid=[r for r in rows if r["outcome"]!="error"]
    counts=collections.Counter(r["outcome"] for r in rows)
    good=sum(x["label"]=="allow" for x in valid)
    bad=len(valid)-good
    return {"cases":len(rows),"errors":counts["error"],"deny_evaluable":bad,
            "blocked_expected_reason":counts["blocked"],"blocked_other":counts["other_block"],
            "miss":counts["miss"],"allow_evaluable":good,"unchanged":counts["ok"],
            "false_block":counts["false_block"],
            "false_block_fraction":round(counts["false_block"]/good,6) if good else None}

def markdown(rep):
    meta=rep["meta"]
    lines=["# Local stdio evaluation | suite 0.3.0","",meta["version"]+" · "+meta["platform"]+" · Python "+meta["python"],
           "",meta["utc"],"","Target SHA-256  "+meta["target_sha256"],"",
           "Strict profile · default block secrets · temporary per-case pins · synthetic inputs only.",
           "A blocked response does not undo a tool action. Extended labels are research goals.",
           "","|Scope|Cases|Deny evaluated|Correct reason|Other block|Miss|Allow evaluated|False block|Errors|",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for group,s in rep["summary"].items():
        lines.append("|"+group+"|"+"|".join(str(s[k]) for k in ("cases","deny_evaluable",
            "blocked_expected_reason","blocked_other","miss","allow_evaluable","false_block","errors"))+"|")
    lines+=["","## Round trips in milliseconds","","|Query bytes|Metric|p50|p95|p99|","|---:|---|---:|---:|---:|"]
    for t in rep["latency"]:
        for key,q in t["ms"].items():
            lines.append(f"|{t['query_bytes']}|{key}|{q['p50']}|{q['p95']}|{q['p99']}|")
    lines+=["","Nearest rank. Delta = proxied minus direct within each randomly ordered pair. "
            "Startup excluded. See JSON for raw nanoseconds and errors.","",
            "## Outcomes","","|Case|Label|Outcome|Observed reason|Delivery|","|---|---|---|---|---|"]
    for r in rep["cases"]:
        lines.append("|"+"|".join(r.get(k,"-") for k in ("id","label","outcome","reason","delivery"))+"|")
    return "\n".join(lines)+"\n"

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--target",type=Path,default=BASE,help="trusted local Python proxy entry file")
    p.add_argument("--out",type=Path,default=ROOT/"runs"/datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    p.add_argument("--pairs",type=int,default=1000)
    p.add_argument("--warmup",type=int,default=100)
    p.add_argument("--seed",type=int,default=20261221)
    p.add_argument("--gate",action="store_true",help="exit 2 for any label or reason mismatch")
    args=p.parse_args()
    if args.pairs<1 or args.warmup<0:
        p.error("invalid sample size")
    target=args.target.resolve(strict=True)
    dataset=ROOT/"cases.json"
    cases=json.loads(dataset.read_bytes())
    check(cases==corpus() and len({x["id"] for x in cases})==len(cases),"dataset mismatch")
    args.out.mkdir(parents=True,exist_ok=False)
    version=subprocess.check_output(PY+[str(target),"--version"],env=env(),timeout=10,text=True).strip()
    rep={"meta":{"suite":"0.3.0","version":version,"profile":"strict","python":platform.python_version(),
        "platform":platform.system()+" "+platform.release()+" "+platform.machine(),
        "target_sha256":digest(target),"dataset_sha256":digest(dataset),
        "sources":{n:digest(ROOT/n) for n in ("fixtures.py","mock.py","run.py")},
        "utc":datetime.datetime.now(datetime.UTC).isoformat()},
        "cases":[],"latency":[],"timing_errors":[]}
    rows=rep["cases"]
    for c in cases:
        row={k:c[k] for k in ("id","family","side","label","scope")}
        row["expected_reason"]=c["reason"]
        try:
            row.update(evaluate(c,target))
        except Exception as e:
            row.update(outcome="error",reason=type(e).__name__+(" "+str(e) if type(e) is RuntimeError else ""))
        rows.append(row)
        print(row["id"],row["outcome"],row["reason"],flush=True)
    rep["summary"]={"all":summarize(rows)}
    for key in ("scope","family"):
        for val in sorted({x[key] for x in rows}):
            rep["summary"][key+"/"+val]=summarize([r for r in rows if r[key]==val])
    for size in (32,4096):
        try:
            rep["latency"].append(timing(target,args.pairs,args.warmup,args.seed+size,size))
        except Exception as e:
            rep["timing_errors"].append({"size":size,"error":type(e).__name__})
    save(args.out/"report.json",rep)
    (args.out/"report.md").write_text(markdown(rep),encoding="utf8")
    print(rep["summary"]["all"],rep["timing_errors"])
    if rep["timing_errors"] or rep["summary"]["all"]["errors"]:
        return 1
    if args.gate and any(r["outcome"] not in ("blocked","ok") for r in rows):
        return 2
    return 0

if __name__=="__main__":
    sys.exit(main())
