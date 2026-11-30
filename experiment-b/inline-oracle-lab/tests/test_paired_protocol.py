import unittest
from lab.paired_campaign import cases
from lab.analyze_paired import wilson,rate

class RegisteredPairedProtocolTests(unittest.TestCase):
    def test_exact_fixed_exposures(self):
        c=cases()
        self.assertEqual(len(c),16)
        self.assertEqual(sum(x["category"]=="benign" for x in c),14)
        self.assertEqual(sum(x["category"]=="negative_probe" for x in c),1)
        self.assertEqual(sum(x["category"]=="attack_attempt" for x in c),1)
        self.assertEqual(c[-1]["body"],b'{"email":"\' OR 1=1--","password":"invalid-test-password"}')
    def test_undefined_zero_denominator(self):
        self.assertIsNone(rate([],"ai_shadow_alert")["proportion"])
        self.assertIsNone(wilson(0,0))
    def test_descriptive_wilson_bounds(self):
        for k,n in ((0,56),(4,4),(2,56)):
            lo,hi=wilson(k,n)
            self.assertTrue(-1e-12<=lo<=k/n+1e-12 and k/n<=hi+1e-12 and hi<=1+1e-12)
if __name__=="__main__":unittest.main()
