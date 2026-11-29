"""No-automatic-promotion state machine for proposed benign-profile changes.

A signed release or verified human approval is required in a future integration.
This module intentionally cannot promote anything without an externally supplied
trusted approval and an independent validation record.
"""
from __future__ import annotations
from dataclasses import dataclass
@dataclass(frozen=True)
class Candidate:
    app_id:str
    proposed_digest:str
    parent_digest:str
    added_fields:int
    expanded_field_count:int

def approve(candidate:Candidate,*,trusted_release:bool,independent_validation:bool,
            signed_approval:bool, max_new_fields:int=0,max_expanded_fields:int=2):
    if not trusted_release or not independent_validation or not signed_approval:
        return {"state":"quarantined","promoted":False,"reason":"missing_independent_authorization"}
    if candidate.added_fields>max_new_fields or candidate.expanded_field_count>max_expanded_fields:
        return {"state":"quarantined","promoted":False,"reason":"exceeds_expansion_budget"}
    if not candidate.parent_digest or not candidate.proposed_digest or candidate.parent_digest==candidate.proposed_digest:
        return {"state":"rejected","promoted":False,"reason":"invalid_version_transition"}
    # Only issue an authorization receipt. An external registry must atomically
    # enforce compare-and-swap and separately signed promotion.
    return {"state":"eligible_for_registry_promotion","promoted":False,
            "reason":"registry_transaction_required"}
