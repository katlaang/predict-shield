from datetime import datetime, timezone
import unittest

from predict_shield.independence import RegisteredSource, SourceRegistry
from predict_shield.assessment import Evidence, Outcome, assess


class ScopeEncodingTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.registry = SourceRegistry([RegisteredSource("probe", "verifier", b"k" * 32)])

    def test_separator_cannot_change_scope(self):
        tag = self.registry.attest("probe", asset="a\x1fb", assertion="c",
                                   observed_pass=True, observed_at=self.now)
        self.assertTrue(self.registry.verify(
            "probe", tag, asset="a\x1fb", assertion="c",
            observed_pass=True, observed_at=self.now))
        self.assertFalse(self.registry.verify(
            "probe", tag, asset="a", assertion="b\x1fc",
            observed_pass=True, observed_at=self.now))
        evidence = Evidence("a", "b\x1fc", True, self.now, "probe", False,
                            independence_attestation=tag)
        self.assertIsNot(assess("a", "b\x1fc", [evidence], registry=self.registry,
                                now=self.now).outcome, Outcome.VERIFIED)

    def test_source_boundary_is_bound(self):
        self.registry.register(RegisteredSource("b\x1fprobe", "other", b"k" * 32))
        tag = self.registry.attest("b\x1fprobe", asset="a", assertion="x",
                                   observed_pass=True, observed_at=self.now)
        self.assertFalse(self.registry.verify(
            "probe", tag, asset="a", assertion="x",
            observed_pass=True, observed_at=self.now))

    def test_changed_observation_is_rejected(self):
        tag = self.registry.attest("probe", asset="a", assertion="c",
                                   observed_pass=True, observed_at=self.now)
        self.assertFalse(self.registry.verify(
            "probe", tag, asset="a", assertion="c",
            observed_pass=False, observed_at=self.now))


if __name__ == "__main__":
    unittest.main()
