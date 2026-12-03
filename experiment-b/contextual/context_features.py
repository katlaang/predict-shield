"""Contextual AI experiment CTX-0: trust contract and fixed feature extraction.

No exploit labels, response bodies, JWT contents, or independently adjudicated
outcome oracles are permitted as predictor inputs. Missing trusted context
abstains and must never cause automatic authorization.
"""
from __future__ import annotations
from dataclasses import dataclass
import math

ROLE=("member","analyst","operator")
METHOD=("GET","POST")
FAMILY=("vehicle_location","vehicle_list","account_profile")
FEATURE_NAMES=("role_member","role_analyst","role_operator",
 "method_get","method_post","endpoint_vehicle_location","endpoint_vehicle_list",
 "endpoint_account_profile","log_time_delta","known_session",
 "known_resource_prior","prior_success_rate","log_resource_access_frequency")

@dataclass(frozen=True)
class TrustedContext:
    actor_id:str
    role:str
    method:str
    endpoint_family:str
    time_delta_s:float
    known_session:bool
    known_resource_from_prior_authorized_history:bool|None
    prior_success_rate:float
    resource_access_frequency:int
    provenance:str="signed_identity_session_and_pre_request_audit"
    def valid(self):
        return (bool(self.actor_id) and self.provenance=="signed_identity_session_and_pre_request_audit"
          and self.role in ROLE and self.method in METHOD and self.endpoint_family in FAMILY
          and isinstance(self.time_delta_s,(int,float)) and math.isfinite(self.time_delta_s) and self.time_delta_s>=0
          and isinstance(self.prior_success_rate,(int,float)) and math.isfinite(self.prior_success_rate)
          and 0<=self.prior_success_rate<=1
          and isinstance(self.resource_access_frequency,int) and self.resource_access_frequency>=0
          and isinstance(self.known_session,bool)
          and (isinstance(self.known_resource_from_prior_authorized_history,bool)
               or self.known_resource_from_prior_authorized_history is None))
    def requires_review(self):
        return (not self.valid() or not self.known_session
            or self.known_resource_from_prior_authorized_history is None)
    def features(self):
        if self.requires_review():raise ValueError("Context untrusted or incomplete; abstain")
        return [float(self.role==x) for x in ROLE]+[float(self.method==x) for x in METHOD]+[
           float(self.endpoint_family==x) for x in FAMILY]+[
           math.log1p(self.time_delta_s),float(self.known_session),
           float(self.known_resource_from_prior_authorized_history),
           float(self.prior_success_rate),math.log1p(self.resource_access_frequency)]
    @classmethod
    def from_trusted_event(cls,event:dict,*,verified_provenance:bool=False):
        """Caller must verify a signed identity/session and independently
        maintained *prior* activity record. Never accept request headers as proof.
        """
        if not verified_provenance:raise PermissionError("Unverified context source")
        expected={"actor_id","role","method","endpoint_family","time_delta_s",
                  "known_session","known_resource_from_prior_authorized_history",
                  "prior_success_rate","resource_access_frequency"}
        if not expected.issubset(event):raise ValueError("Required field missing")
        return cls(**{k:event[k] for k in expected})
