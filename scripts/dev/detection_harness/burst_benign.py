import sys, json, collections, itertools, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../tests"))
import _optional_deps  # noqa
from _engine import X, B
det = collections.Counter(); n = 0; ex = []
for path in sys.argv[1:]:
    with open(path) as fh:
        while True:
            chunk = list(itertools.islice(fh, 100000))
            if not chunk:
                break
            fm, rows, _ = X.read("".join(chunk))
            norm = X.normalize(rows, X.detect_columns(rows)) if rows else []
            X.sigma_pass(norm)
            found = B.run(norm)
            n += len(rows)
            for r in norm:
                if r["n"].get("severity") in ("medium", "high", "critical"):
                    det[r["n"].get("rule")] += 1
            for f in found:
                det["[behaviour] " + f["n"]["rule"]] += 1
                if "burst" in f["raw"]["behaviour"]:
                    ex.append(f["n"]["message"][:300])
            print(f"{n:,} rows", file=sys.stderr, flush=True)
print(json.dumps({"rows": n, "detections": det.most_common(40), "burst_examples": ex[:10]}, indent=1))
