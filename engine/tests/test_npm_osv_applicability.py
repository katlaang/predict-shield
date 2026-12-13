"""No-network contract checks for installed npm + OSV CVE correlation."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from predict_shield.npm_osv_applicability import (
    correlate, inspect_installed, osv_exact,
)


class NpmOsvTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        package = self.root / "node_modules" / "lodash"
        package.mkdir(parents=True)
        (package / "package.json").write_text(
            json.dumps({"name": "lodash", "version": "4.17.18"}))
        (self.root / "package-lock.json").write_text(
            json.dumps({"lockfileVersion": 3,
                        "packages": {"node_modules/lodash": {"version": "4.17.18"}}}))

    def runner(self, args, **kwargs):
        self.assertEqual(args[:4], ["npm", "ls", "--depth=0", "--json"])
        self.assertEqual(kwargs["cwd"], self.root)
        return SimpleNamespace(returncode=0, stdout=json.dumps(
            {"dependencies": {"lodash": {"version": "4.17.18"}}}), stderr="")

    def test_actual_manifest_lock_and_npm_agree(self):
        out = inspect_installed(self.root, "lodash", runner=self.runner)
        self.assertEqual(out["installed_version"], "4.17.18")
        self.assertEqual(len(out["package_manifest_sha256"]), 64)

    def test_installed_version_mismatch_refused(self):
        p = self.root / "node_modules" / "lodash" / "package.json"
        p.write_text(json.dumps({"name": "lodash", "version": "4.17.17"}))
        with self.assertRaises(ValueError):
            inspect_installed(self.root, "lodash", runner=self.runner)

    def test_missing_npm_inventory_refused(self):
        with self.assertRaises(ValueError):
            inspect_installed(self.root, "lodash", runner=lambda *a, **k:
                              SimpleNamespace(returncode=1, stdout="{}", stderr=""))

    def test_symlink_escaping_root_refused(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        original = self.root / "package-lock.json"
        original.unlink()
        outside_file = Path(outside.name) / "package-lock.json"
        outside_file.write_text(json.dumps({"packages": {}}))
        original.symlink_to(outside_file)
        with self.assertRaises(ValueError):
            inspect_installed(self.root, "lodash", runner=self.runner)

    def test_osv_alias_pagination(self):
        requests = []
        def fetch(req):
            requests.append(req)
            if len(requests) == 1:
                return {"vulns": [{"id": "GHSA-p6mc-m468-83gw",
                                   "aliases": ["CVE-2020-8203"]}],
                        "next_page_token": "next"}
            return {"vulns": [{"id": "GHSA-another", "aliases": []}]}
        out = osv_exact("lodash", "4.17.18", query=fetch)
        self.assertEqual(len(out["vulnerabilities"]), 2)
        self.assertEqual(requests[1]["page_token"], "next")
        self.assertEqual(out["page_count"], 2)

    def test_repeated_page_refused(self):
        with self.assertRaises(ValueError):
            osv_exact("lodash", "4.17.18",
                      query=lambda q: {"vulns": [], "next_page_token": "loop"})

    def test_known_alias_is_only_a_package_version_match(self):
        installed = inspect_installed(self.root, "lodash", runner=self.runner)
        osv = osv_exact("lodash", "4.17.18",
                        query=lambda q: {"vulns": [
                            {"id": "GHSA-p6mc-m468-83gw", "aliases": ["CVE-2020-8203"]}]})
        row = correlate(installed, osv, "CVE-2020-8203", "fictional-npm-1")
        self.assertEqual(row["status"], "PACKAGE_VERSION_LISTED_FOR_CVE")
        self.assertFalse(row["asset_vulnerability_independently_confirmed"])
        self.assertEqual(row["exploitable_in_application"], "UNKNOWN")
        self.assertFalse(row["action_executed"])

    def test_no_osv_alias_never_asserts_safe(self):
        installed = inspect_installed(self.root, "lodash", runner=self.runner)
        row = correlate(installed, {"vulnerabilities": [],
                                   "response_page_sha256": ["a" * 64]},
                        "CVE-2020-8203", "fictional-npm-2")
        self.assertEqual(row["status"], "NO_OSV_MATCH_FOR_CVE")
        self.assertEqual(row["exploitable_in_application"], "UNKNOWN")

    def test_injection_like_npm_name_rejected(self):
        with self.assertRaises(ValueError):
            inspect_installed(self.root, "--prefix=/", runner=self.runner)


if __name__ == "__main__":
    unittest.main()
