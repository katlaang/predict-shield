"""Registered CTX-0 synthetic event generation with disjoint actor splits.

Synthetic probe intent is separately archived only for AFTER scoring, NEVER
supplied to the model or to threshold selection.
"""
from __future__ import annotations
from context_features import TrustedContext
def cohort(prefix,users,probes=False):
    out=[]
    for u in range(users):
        user=f"{prefix}-u{u:02d}"
        resources=(f"{prefix}-r{u:02d}-a",f"{prefix}-r{u:02d}-b")
        for j in range(12):
            family=("vehicle_location","vehicle_list","account_profile")[j%3]
            item=resources[j%2]
            # Synthetic normal history, not actual CRAPI access-control state.
            c=TrustedContext(actor_id=user,role=("member","analyst","operator")[u%3],
               method="GET",endpoint_family=family,time_delta_s=15+3*j+(u%4),
               known_session=True,
               known_resource_from_prior_authorized_history=True,
               prior_success_rate=0.91+0.01*(u%3),
               resource_access_frequency=2+(j%6))
            out.append({"actor":user,"resource":item,"context":c,"is_synthetic_probe":False})
        if probes:
            for k in range(2):
                # Resources deliberately outside previously authorized synthetic
                # history, with no change to purported identity or backend state.
                c=TrustedContext(actor_id=user,role=("member","analyst","operator")[u%3],
                  method="GET",endpoint_family="vehicle_location",
                  time_delta_s=15+3*k+(u%4),known_session=True,
                  known_resource_from_prior_authorized_history=False,
                  prior_success_rate=0.91+0.01*(u%3),
                  resource_access_frequency=0)
                out.append({"actor":user,"resource":f"{prefix}-foreign-{u}-{k}",
                    "context":c,"is_synthetic_probe":True})
    return out
def splits():
    d=cohort("dev",8)
    c=cohort("cal",4)
    t=cohort("test",4,probes=True)
    assert (len(d),len(c),len(t))==(96,48,56)
    identities=[{x["actor"] for x in split} for split in (d,c,t)]
    assert all(not identities[i].intersection(identities[j]) for i in range(3) for j in range(i+1,3))
    assert sum(x["is_synthetic_probe"] for x in t)==8
    return d,c,t
