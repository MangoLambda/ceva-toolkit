# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classify one fresh N3 bench log. Does not open USB or write device state."""
import argparse
import json
from pathlib import Path
import re
import arith
from functools import lru_cache
from probes import design


@lru_cache(maxsize=1)
def prediction_json():
    """Recompute the original fixture from public E420Z examples."""
    return json.dumps(design(), indent=2) + "\n"


def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def analyze(text, previous):
    starts = re.findall(r"mrs: generation=([0-9a-f]{8}) wide=(\d+) filter=(\d+)", text)
    require(len(starts)==1, "need one fresh, isolated startup log")
    gen,wide,filt=starts[0]
    require(gen != "00000000" and gen not in previous and (wide,filt)==("0","1"),"stale generation or wrong settings")
    require("power cycle" not in text.lower() and "recovery failed" not in text.lower(),"recovery warning")
    events = [s.strip() for s in text.splitlines() if any(t in s for t in
              ("mrs: generation=", "mrs: idle_cookie=", "mrs: done=", "mrs: output bytes=",
               "isa1 ", "service: stock radio verified"))]
    require(len(events)==24, "missing or duplicate events")
    require(events[0].endswith(f"mrs: generation={gen} wide=0 filter=1") and
            events[1].endswith("mrs: idle_cookie=1") and
            re.search(r"mrs: done=1 elapsed_us=\d+ tick_delta=[1-9]\d* boots_delta=1 counters_ok=1 poll_err=0$",events[2]) and
            re.search(r"mrs: output bytes=2624 mismatches=0 all_match=1 total_ms=\d+$",events[3]),
            "startup comparison failed")
    prefix=f"isa1 gen={gen} "
    require(events[4].endswith(prefix+"stop=1"),"STOP not confirmed")
    require(events[-3].endswith(prefix+"complete=1") and
            events[-2].endswith("service: stock radio verified") and
            events[-1].endswith("service: isa1 recovery=0"),"incomplete capture or stock recovery")
    rows=[]
    for i,line in enumerate(events[5:-3]):
        m=re.search(prefix+f"row={i}"+r"((?: [0-9a-f]{8}){16})$",line)
        require(m,"wrong generation, row order or length")
        rows.append([int(x,16) for x in m[1].split()])
    require(rows[0]==rows[-1]==[0xa5a5a5a5]*16,"guard changed")
    rows=rows[1:-1]
    require(all(row != [0xcccccccc]*16 for row in rows),"unwritten result")
    expected=arith.expected()
    require(rows[0]==rows[9]==expected[0],"mode 1 reference changed")
    predictions=json.loads(prediction_json())
    require(predictions["input_re_im_re_im"]==list(map(list,arith.PAIRS[:3])),"probe input drift")
    modes={}
    for mode,row,ref in zip(arith.MODES,rows,expected):
        if mode==1:
            continue
        signature=" ".join(f"{word:08X}" for word in row[:3])
        fits=predictions["predictions"][str(mode)].get(signature,[])
        def fits_all(model):
            if model=="zero":
                return not any(row)
            conj,k,policy=model
            def q(x):
                if k <= 0: return (x << -k)&65535
                if policy=="nearest_up": x += 1<<(k-1)
                if policy=="truncate" and x<0: x += (1<<k)-1
                return (x>>k)&65535
            for (a,b,c,d),w in zip(arith.PAIRS,row):
                if conj: d=-d
                if w != q(a*c-b*d) | (q(a*d+b*c)<<16): return False
            return True
        modes[mode]=dict(sim_match=row==ref, models=[m for m in fits if fits_all(m)],signature=signature)
    errors={name:[i for i,(a,b) in enumerate(zip(row,ref)) if a!=b]
            for name,row,ref in zip(("VA3","VB3","VA4","VB4"),rows[10:],expected[10:])}
    return dict(generation=gen,stop_and_stock=True,mode1_controls=True,modes=modes,
                bundle_lane_mismatches=errors,all_match=rows==expected)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("log",type=Path)
    p.add_argument("--previous",nargs="*",default=[])
    args=p.parse_args()
    try:
        result=analyze(args.log.read_text(errors="replace"),args.previous)
    except ValueError as exc:
        p.exit(2,f"INVALID: {exc}\n")
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result["all_match"] else 1)
