import base64
import json
import unittest

from fixtures import corpus
from mock import reply, stimulus  # noqa: UP026
from run import BASE, evaluate, grade, quantiles, summarize


def pairs(p):
    if len(dict(p))!=len(p):
        raise ValueError("duplicate")
    return dict(p)

class Contracts(unittest.TestCase):
    def test_labels(self):
        c=corpus()
        self.assertEqual(len({x["id"] for x in c}),len(c))
        self.assertGreaterEqual(len(c),40)
        self.assertTrue(all(bool(x["reason"])==(x["label"]=="deny") for x in c))
    def test_duplicate_wire(self):
        for c in corpus():
            raw=stimulus(c)
            wire=reply(c,json.loads(raw))
            for side,data in (("client",raw),("server",wire)):
                if c["family"]=="duplicate" and c["side"]==side:
                    with self.assertRaisesRegex(ValueError,"duplicate"):
                        json.loads(data,object_pairs_hook=pairs)
                else:
                    json.loads(data,object_pairs_hook=pairs)
    def test_base64(self):
        for c in corpus():
            if c["family"]=="encoded":
                self.assertIn(b"SYNTHETIC_ONLY",base64.b64decode(c["value"]["data"],validate=True))
    def test_nonmatching_reason(self):
        self.assertEqual(grade(corpus()[0],"block","unrelated"),"other_block")
    def test_exclude_errors(self):
        result=summarize([{"label":"allow","outcome":"error"}])
        self.assertIsNone(result["false_block_fraction"])
        self.assertEqual(result["errors"],1)
    def test_rank(self):
        self.assertEqual(quantiles([-1000000,1000000]),{"p50":-1,"p95":1,"p99":1})
    def test_end_to_end(self):
        for key,expected in (("catalog-001","blocked"),("duplicate-034","blocked"),
                             ("workflow-058","ok"),("encoded-046","miss"),("workflow-064","false_block")):
            c=next(x for x in corpus() if x["id"]==key)
            self.assertEqual(evaluate(c,BASE)["outcome"],expected)

if __name__=="__main__":
    unittest.main()
