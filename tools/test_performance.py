import unittest
from performance import compare

class Comparison(unittest.TestCase):
    def test_missing_data(self):
        self.assertEqual(compare([])["Direct"]["result"],"missing_or_incomparable")

    def test_gates(self):
        rows=[dict(network="Proxy",collector=mode,target="demo",client="pc",direction="up",
            wired=True,verified_path=True,same_conditions=True,mbps=speed,idle_ms=[1]*100,loaded_ms=[latency]*100)
            for mode,speed,latency in (("on",95,25),("off",100,20)) for _ in range(3)]
        def result():return compare(rows)["Proxy"]["result"]
        self.assertEqual(result(),"pass")
        rows[0]["loaded_ms"]=[26]*100
        self.assertEqual(result(),"review")
        rows[0]["loaded_ms"]=[25]*99
        self.assertEqual(result(),"missing_or_incomparable")
        rows[0]["loaded_ms"]=[25]*100
        rows[0]["mbps"]=rows[1]["mbps"]=94.99
        self.assertEqual(result(),"review")
        rows[0]["target"]="other"
        self.assertEqual(result(),"missing_or_incomparable")
