"""Evaluate controlled client tests. Never changes router state or generates traffic."""
import json, math, statistics, sys
from pathlib import Path

def valid(v):
    return type(v) in (float,int) and math.isfinite(v) and v>=0

def compare(rows):
    results={}
    for network in ("Direct","Proxy","Game"):
        selected=[r for r in rows if r.get("network")==network]
        def score(mode):
            group=[r for r in selected if r.get("collector")==mode]
            if len(group)!=3: return None
            rates,loaded,idle=[],[],[]
            for r in group:
                if not valid(r.get("mbps")) or not r["mbps"]:return None
                if not all(r.get(k) is True for k in ("wired","verified_path","same_conditions")):return None
                rates.append(r["mbps"])
                for key,dest in (("idle_ms",idle),("loaded_ms",loaded)):
                    vals=r.get(key,[])
                    if not isinstance(vals,list) or len(vals)<100 or not all(map(valid,vals)):return None
                    dest.append(sorted(vals)[math.ceil(len(vals)*0.95)-1])
            return dict(mbps=statistics.median(rates),idle_p95=idle,loaded_p95=loaded)
        off,on=score("off"),score("on")
        identity={(r.get("client"),r.get("target"),r.get("direction")) for r in selected}
        if not off or not on or len(identity)!=1 or not all(next(iter(identity))) or len(selected)!=6:
            results[network]={"result":"missing_or_incomparable"}
            continue
        drop=100*(1-on["mbps"]/off["mbps"])
        delays=[a-b for a,b in zip(on["loaded_p95"],off["loaded_p95"])]
        results[network]=dict(result="pass" if drop<=5+1e-9 and max(delays)<=5 else "review",
                               median_drop_percent=round(drop,4),loaded_p95_delta_ms=delays,off=off,on=on)
    return results

if __name__=="__main__":
    rows=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
    print(json.dumps(compare(rows),ensure_ascii=False,indent=2))
