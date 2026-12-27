"""Independent libinjection evidence and explicitly configured policy.

Observe is default. No self-training and no automatic profile promotion.
This is a research proxy, not a production enforcement claim.
"""
from __future__ import annotations
import json
from urllib.parse import parse_qsl,urlsplit

def candidate_values(target: str, body: bytes, content_type: str) -> list[str]:
    values=[v for _,v in parse_qsl(urlsplit(target).query,keep_blank_values=True)]
    raw=body.decode("utf-8","replace")
    if raw:
        if "application/json" in content_type:
            try:
                def walk(value):
                    if isinstance(value,dict):
                        for x in value.values():yield from walk(x)
                    elif isinstance(value,list):
                        for x in value:yield from walk(x)
                    elif value is not None:yield str(value)
                values.extend(walk(json.loads(raw)))
            except (ValueError,TypeError):
                values.append(raw)
        elif "application/x-www-form-urlencoded" in content_type:
            values.extend(v for _,v in parse_qsl(raw,keep_blank_values=True))
        else:
            values.append(raw)
    return values

def signatures(target: str, body: bytes, content_type: str):
    import libinjection
    values=candidate_values(target,body,content_type)
    matches=[v for v in values if bool(libinjection.is_sql_injection(v)["is_sqli"])]
    return {"libinjection_flag":bool(matches),"matched_values":len(matches),"input_values":len(values)}

def decision(field_alert: bool,libinjection_flag: bool,mode: str="observe"):
    if mode not in ("observe","enforce"):raise ValueError("unexpected policy mode")
    # Avoid mistaking anomaly/novelty for evidence of maliciousness.
    if mode=="observe":return {"verdict":"observe","enforced":False,"reason":"shadow_only"}
    if libinjection_flag:
        return {"verdict":"block","enforced":True,"reason":"libinjection_sqli"}
    if field_alert:
        return {"verdict":"drift_review","enforced":False,"reason":"unverified_novelty"}
    return {"verdict":"allow","enforced":False,"reason":"not_flagged"}
