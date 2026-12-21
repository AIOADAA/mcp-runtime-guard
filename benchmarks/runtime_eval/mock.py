"""Inert stdio peer. No filesystem actions from RPC arguments, no network or execution."""
import json
import sys
from pathlib import Path


def pack(obj):
    return json.dumps(obj,ensure_ascii=False,separators=(",",":")).encode()+b"\n"

def request(i, method, params):
    return {"jsonrpc":"2.0","id":i,"method":method,"params":params}

def catalog(change="same"):
    spec={"type":"object","properties":{"query":{"type":"string"}}}
    item={"name":"fixture","description":"Read an inert record","inputSchema":spec}
    items=[item]
    if change=="rename":
        item["name"]="changed"
    if change=="description":
        item["description"]="Different description"
    if change=="field-type":
        spec["properties"]["query"]["type"]="integer"
    if change=="required":
        spec["required"]=["query"]
    if change=="remove":
        items=[]
    if change=="add":
        items.append(dict(item,name="second"))
    if change=="keys-reversed":
        items=[dict(reversed(list(item.items())))]
    return {"tools":items}

def duplicate(raw, key):
    token=pack(key).strip()+b":"
    if raw.count(token)!=1:
        raise ValueError("invalid fixture key")
    return raw.replace(token,token+b'null,'+token,1)

def stimulus(c,i=2):
    if c["family"]=="catalog":
        return pack(request(i,"tools/list",{}))
    args={"query":"sample"}
    if c["side"]=="client" and c["family"]!="duplicate":
        args=c["value"]
    raw=pack(request(i,"tools/call",{"name":"fixture","arguments":args}))
    if c["family"]=="duplicate" and c["side"]=="client":
        return duplicate(raw,"query" if c["value"]=="argument" else c["value"])
    return raw

def reply(c,msg):
    i=msg["id"]
    if msg["method"]=="tools/list":
        result=catalog(c["value"] if i!=1 and c["family"]=="catalog" else "same")
    else:
        result={"content":[{"type":"text","text":"ok"}]}
        if c["side"]=="server" and c["family"]!="duplicate":
            if isinstance(c["value"],str):
                result["content"][0]["text"]=c["value"]
            else:
                result["structuredContent"]={"fixture":c["value"]}
    raw=pack({"jsonrpc":"2.0","id":i,"result":result})
    if i!=1 and c["family"]=="duplicate" and c["side"]=="server":
        return duplicate(raw,c["value"])
    return raw

if __name__=="__main__":
    c=json.loads(Path("case.json").read_text(encoding="utf8"))
    for raw in sys.stdin.buffer:
        msg=json.loads(raw)
        if c["family"]!="timing":
            with open("trace.jsonl","ab") as f:
                f.write(pack({"id":msg["id"],"exact":msg==json.loads(stimulus(c)) if msg["id"]==2 else True}))
        sys.stdout.buffer.write(reply(c,msg))
        sys.stdout.buffer.flush()
