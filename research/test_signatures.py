# SPDX-License-Identifier: AGPL-3.0-or-later
import unittest
from analyze import analyze
import arith


def fixture():
    gen="1234abcd"
    lines=[f"mrs: generation={gen} wide=0 filter=1","mrs: idle_cookie=1",
           "mrs: done=1 elapsed_us=12 tick_delta=1 boots_delta=1 counters_ok=1 poll_err=0",
           "mrs: output bytes=2624 mismatches=0 all_match=1 total_ms=23",f"isa1 gen={gen} stop=1"]
    guard=[0xa5a5a5a5]*16
    for i,row in enumerate([guard]+arith.expected()+[guard]):
        lines.append(f"isa1 gen={gen} row={i} "+" ".join(f"{x:08x}" for x in row))
    lines.extend([f"isa1 gen={gen} complete=1","service: stock radio verified","service: isa1 recovery=0"])
    return "\n".join(lines)

class Bench(unittest.TestCase):
    def test_capture(self):
        d=analyze(fixture(),[])
        self.assertTrue(d["all_match"])
        for mode in (11,12,13,14,15):
            self.assertEqual(d["modes"][mode]["models"], [[True,19-mode,"floor"]])
        self.assertEqual(d["modes"][6]["models"],["zero"])

    def test_missing(self):
        lines=fixture().splitlines()
        for i in range(len(lines)):
            with self.assertRaises(ValueError):
                analyze("\n".join(lines[:i]+lines[i+1:]),[])

    def test_reject(self):
        s=fixture()
        for a,b in [("row=5 ","row=6 "),("stop=1","stop=0"),("generation=1234abcd","generation=aaaaaaaa"),
                    ("a5a5a5a5","00000000"),("complete=1","complete=0"),("recovery=0","recovery=2"),
                    ("mismatches=0","mismatches=1"),("wide=0","wide=1"),("idle_cookie=1","idle_cookie=0")]:
            with self.assertRaises(ValueError): analyze(s.replace(a,b,1),[])
        with self.assertRaises(ValueError): analyze(s,["1234abcd"])
        with self.assertRaises(ValueError): analyze(s+s,[])

    def test_lane_errors(self):
        lines=fixture().splitlines()
        for row in (1,10,11,12,13,14):
            altered=lines[:]
            altered[row+5]=altered[row+5][:-8]+"badc0ded"
            if row in (1,10):
                with self.assertRaises(ValueError): analyze("\n".join(altered),[])
            else:
                d=analyze("\n".join(altered),[])
                self.assertFalse(d["all_match"])
                self.assertIn([15],d["bundle_lane_mismatches"].values())
