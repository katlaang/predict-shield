"""Local unittest fixtures for the read-only defensive checks."""
import unittest
from defensive_checks import audit_dns, audit_iis

class SecurityChecksTest(unittest.TestCase):
    def test_dangling_requires_release_proof(self):
        fixture = {"dns_records":[{"type":"A","name":"stale.example.test","value":"198.51.100.7"}],
                   "accounts":[{"authenticated":True,"complete":True,"allocated_eips":[]}],
                   "documented_released_eips":["198.51.100.7"]}
        self.assertEqual(audit_dns(fixture)[0]["verdict"], "confirmed_dangling_record")
        fixture["accounts"][0]["complete"] = False
        self.assertEqual(audit_dns(fixture)[0]["verdict"], "unknown_inventory")
    def test_unknown_external_address_not_declared_dangling(self):
        fixture = {"dns_records":[{"type":"A","name":"partner.example.test","value":"203.0.113.4"}],
                   "accounts":[{"authenticated":True,"complete":True,"allocated_eips":[]}]}
        self.assertEqual(audit_dns(fixture)[0]["verdict"], "unresolved_ownership")
    def test_owned_eip(self):
        fixture = {"dns_records":[{"type":"A","name":"app.example.test","value":"203.0.113.4"}],
                   "accounts":[{"authenticated":True,"complete":True,"allocated_eips":["203.0.113.4"]}]}
        self.assertEqual(audit_dns(fixture)[0]["verdict"], "owned")
    def test_iis_patch_action(self):
        host = {"id":"lab","iis":True,"classic_aspnet":True,"internet_facing":True,
                "nemesiis_patch_verified":False,"reboot_after_patch_verified":False}
        self.assertEqual(audit_iis({"hosts":[host]})[0]["verdict"], "patch_action_required")
    def test_host_telemetry_is_not_exploit_confirmation(self):
        host = {"id":"lab","iis":True,"classic_aspnet":True,
                "nemesiis_patch_verified":True,"reboot_after_patch_verified":True,
                "events":[{"parent_image":"w3wp.exe","image":"vbc.exe"}]}
        record = audit_iis({"hosts":[host]})[0]
        self.assertEqual(record["verdict"], "investigate_host_indicators")
        self.assertIn("no confirmed exploit success", " ".join(record["reasons"]))
    def test_verified_patch_without_signal(self):
        host = {"id":"lab","iis":True,"classic_aspnet":True,
                "nemesiis_patch_verified":True,"reboot_after_patch_verified":True}
        self.assertEqual(audit_iis({"hosts":[host]})[0]["verdict"], "update_verified_in_inventory")
    def test_missing_patch_evidence_not_safe(self):
        host = {"id":"lab","iis":True,"classic_aspnet":True}
        self.assertEqual(audit_iis({"hosts":[host]})[0]["verdict"], "patch_status_unknown")

if __name__ == "__main__":
    unittest.main()
