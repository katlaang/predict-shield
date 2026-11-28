"""Controlled tests of registered offline telemetry perturbations."""
import copy
import unittest

from run_study import corrupt, contract_valid, grouped_bootstrap, source_complete, NODES, SEEDS


def sample():
    return [{
        "node":n, "observed":True, "observed_at_monotonic":1000.0+i*.01,
        "applied_revision":2, "cache_age_ms":20, "handled_events":3,
        "legitimate_service_latency_ms":10, "refresh_failed":False,
        "scheduled_callbacks_pending":0
    } for i,n in enumerate(NODES)]


class TelemetryInterventionTests(unittest.TestCase):
    def test_clean_preserved_without_mutating_source(self):
        original=sample()
        keep=copy.deepcopy(original)
        result=corrupt(original,"clean",SEEDS[0],"G",0)
        self.assertEqual(keep,original)
        self.assertTrue(source_complete(result))
        self.assertEqual(contract_valid(result),(True,"accepted"))

    def test_missing_and_schema_fail_closed(self):
        for condition,observed in [("missing_one",3),("missing_three",1),("schema_mismatch",0)]:
            res=corrupt(sample(),condition,SEEDS[1],"G",1)
            self.assertEqual(sum(x["observed"] for x in res),observed)
            self.assertEqual(contract_valid(res)[1],"missing_operator_reading")

    def test_corrupted_node_identity_is_rejected(self):
        corrupted=corrupt(sample(),"duplicate_identity",SEEDS[0],"G",0)
        self.assertEqual(contract_valid(corrupted)[1],"duplicate_or_substituted_node")

    def test_monotonic_source_timestamp_anomaly(self):
        corrupted=corrupt(sample(),"stale_timestamp",SEEDS[0],"G",0)
        self.assertEqual(contract_valid(corrupted)[1],"inconsistent_node_sample_times")

    def test_random_seed_determines_which_sensor_changes(self):
        for seed in SEEDS:
            self.assertEqual(corrupt(sample(),"missing_one",seed,"X",2),
                             corrupt(sample(),"missing_one",seed,"X",2))

    def test_cluster_bootstrap_not_trial_level(self):
        rows=[]
        for group in ("A","B"):
            for policy in ("AI_contract","AI_naive"):
                for repeat in range(3):
                    rows.append({"condition":"missing_one","group":group,"policy":policy,
                                 "composite_success":bool(group=="A" and policy=="AI_contract")})
        r=grouped_bootstrap(rows,"missing_one")
        self.assertEqual(r["groups"],2)
        self.assertEqual(r["difference"],.5)
        self.assertEqual(len(r["ci95"]),2)


if __name__=="__main__":
    unittest.main()
