import unittest
from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import model as m
from .campaign import ACTOR_DOMAIN, DOMAINS, Worker, acquire


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.claim = m.Claim(1)
        self.commitment = self.claim.commitment
        self.full = dict.fromkeys(m.NODES, 403)

    def test_original_scope_contract(self):
        self.assertEqual(m.verdict(self.claim, self.commitment, self.full), "VERIFIED")
        partial = dict(self.full)
        partial.pop(m.NODES[-1])
        self.assertEqual(m.verdict(self.claim, self.commitment, partial), "INDETERMINATE")
        partial[m.NODES[0]] = 200
        self.assertEqual(m.verdict(self.claim, self.commitment, partial), "NOT VERIFIED")
        self.assertEqual(m.verdict(self.claim, self.commitment, partial, False), "INDETERMINATE")

    def test_scope_cannot_shrink_expand_or_change_revision(self):
        for altered in (replace(self.claim, expected=m.NODES[:-1]),
                        replace(self.claim, expected=m.NODES + ("enforcer-5",)),
                        replace(self.claim, revision=2)):
            self.assertEqual(m.verdict(altered, self.commitment, self.full), "INDETERMINATE")
            self.assertNotEqual(altered.commitment, self.commitment)

    def test_fixed_order_and_gate(self):
        r = {m.SOURCES[1]: list(m.NODES), m.SOURCES[0]: list(m.NODES)}
        self.assertEqual(m.propose(m.NODES, {}, r, set()), (m.SOURCES[0], m.NODES[0]))
        self.assertEqual(m.propose(m.NODES, {}, r, {(m.SOURCES[0], m.NODES[0])}),
                         (m.SOURCES[1], m.NODES[0]))
        self.assertFalse(m.authorize(self.claim, self.commitment, r, {}, set(), m.ACTOR, m.NODES[0], True))
        self.assertFalse(m.authorize(self.claim, self.commitment, r, {}, set(), m.SOURCES[0], "outside", True))
        self.assertFalse(m.authorize(self.claim, self.commitment, r, {}, set(), m.SOURCES[0], m.NODES[0], False))
        full_budget = {(m.SOURCES[1], n) for n in m.NODES}
        self.assertFalse(m.authorize(self.claim, self.commitment, r, {}, full_budget, m.SOURCES[0], m.NODES[0], True))
        self.assertFalse(m.authorize(self.claim, self.commitment, r, self.full, set(), m.SOURCES[0], m.NODES[0], True))

    def test_signed_actor_and_forged_observer(self):
        actor_key = Ed25519PrivateKey.generate()
        observer_key = Ed25519PrivateKey.generate()
        keys = {m.ACTOR: actor_key.public_key().public_bytes_raw().hex(),
                m.ACTOR_ALIAS: actor_key.public_key().public_bytes_raw().hex(),
                m.SOURCES[0]: observer_key.public_key().public_bytes_raw().hex()}
        for source in keys:
            req = m.challenge(self.claim, source, m.NODES[0], 1)
            body = dict(req, source=source, status=403)
            forged = dict(body, signature=actor_key.sign(m.canonical(body)).hex())
            accepted, why = m.admit(forged, req, keys, DOMAINS, ACTOR_DOMAIN, True)
            self.assertFalse(accepted)
            self.assertEqual(why, "signature" if source == m.SOURCES[0] else "acting_control_domain")
        source = m.SOURCES[0]
        req = m.challenge(self.claim, source, m.NODES[0], 1)
        for status in (200, 403, None):
            body = dict(req, source=source, status=status)
            signed = dict(body, signature=observer_key.sign(m.canonical(body)).hex())
            self.assertEqual(m.admit(signed, req, keys, DOMAINS, ACTOR_DOMAIN, True)[0], status in (200, 403))
            self.assertFalse(m.admit(signed, dict(req, seq=2), keys, DOMAINS, ACTOR_DOMAIN, True)[0])
            self.assertFalse(m.admit(signed, req, keys, DOMAINS, ACTOR_DOMAIN, False)[0])

    def test_separate_generators_and_complete_reach_classification(self):
        r1 = m.registries(1, 10)
        self.assertEqual(r1, m.registries(1, 10))
        p1 = m.plans(2, 10)
        self.assertEqual(p1, m.plans(2, 10))
        plan = dict(state=self.full, primary=dict.fromkeys(m.NODES, False),
                    alternate={s: dict.fromkeys(m.NODES, True) for s in m.SOURCES})
        self.assertEqual(m.stratum(self.claim, {}, plan, {}), "outside_registered_reach")
        self.assertEqual(m.stratum(self.claim, {m.SOURCES[0]: m.NODES}, plan, {}), "recoverable")

    def test_process_observer_admits_negative_and_stops(self):
        workers = {}
        try:
            for s in m.SOURCES:
                workers[s] = Worker("observer", s)
            workers[m.ACTOR] = Worker("actor", m.ACTOR)
            plan = dict(state=dict(self.full, **{m.NODES[0]: 200}),
                        alternate={s: dict.fromkeys(m.NODES, True) for s in m.SOURCES})
            outcome, audit, controls, _ = acquire(
                self.claim, {s: m.NODES for s in m.SOURCES}, plan, workers, {}, 2)
            self.assertEqual(outcome, "NOT VERIFIED")
            self.assertEqual(len(audit), 1)
            self.assertEqual(audit[0]["status"], 200)
            self.assertEqual(len(controls), 3)
            self.assertFalse(any(c["accepted"] for c in controls))
        finally:
            for w in workers.values():
                w.close()


if __name__ == "__main__":
    unittest.main()
