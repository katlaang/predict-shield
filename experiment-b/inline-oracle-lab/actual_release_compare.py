"""Prospective observability study on *actual published* Juice Shop release images.

This measures real schema/response differences, NOT automatic safe adaptation.
It does not infer a benign release change merely because app versions differ.
"""
from __future__ import annotations
import hashlib,json,urllib.error,urllib.request
from pathlib import Path
A="http://127.0.0.1:19091";B="http://127.0.0.1:19092"
CASES=(
    "/rest/admin/application-version",
    "/rest/products/search?q=apple",
    "/rest/products/search?q=orange",
    "/api/Products/",
    "/api/Challenges/",
    "/rest/user/whoami",
)
def schema(v,at=""):
    keys=set()
    if isinstance(v,dict):
        for key,value in v.items():
            name=at+"."+key if at else key
            keys.add(name)
            keys|=schema(value,name)
    elif isinstance(v,list):
        for value in v[:5]:keys|=schema(value,at+"[]")
    return keys
def examine(base,path):
    req=urllib.request.Request(base+path,headers={"Accept":"application/json","User-Agent":"PSReleaseSmoke/1.0"})
    try:
        with urllib.request.urlopen(req,timeout=30) as r:status,body=r.status,r.read()
    except urllib.error.HTTPError as e:status,body=e.code,e.read()
    try:
        parsed=json.loads(body)
        names=sorted(schema(parsed))
    except ValueError:names=[]
    return {"status":status,"response_bytes":len(body),"response_sha256":hashlib.sha256(body).hexdigest(),
            "json_schema_keys":names}
def main():
    results=[]
    for path in CASES:
        a,b=examine(A,path),examine(B,path)
        change={"path":path,"v19_2_1":a,"v20_0_0":b,
                "new_json_paths":sorted(set(b["json_schema_keys"])-set(a["json_schema_keys"])),
                "removed_json_paths":sorted(set(a["json_schema_keys"])-set(b["json_schema_keys"])),
                "http_status_changed":a["status"]!=b["status"]}
        results.append(change)
    report={"experiment":"real_published_release_comparison",
            "releases":["v19.2.1","v20.0.0"],"requests_per_release":len(CASES),
            "findings":results,
            "endpoint_structural_differences":sum(bool(x["new_json_paths"] or x["removed_json_paths"] or x["http_status_changed"]) for x in results),
            "limitation":"A changed response, length or version does not establish novel legitimate user behavior; no adaptive model was evaluated."}
    Path("release-drift-measured.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("REAL_RELEASE_COMPARISON",json.dumps({"requests_per_release":len(CASES),
                 "endpoint_structural_differences":report["endpoint_structural_differences"]}),flush=True)
if __name__=="__main__":main()
