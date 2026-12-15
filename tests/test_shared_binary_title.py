"""A "Shared binary" row names the file.

Found in the audit (jev_test): five rows read "Shared binary seen on 2 hosts",
identical, and could only be told apart by opening each one.
"""
import os
import sys
import unittest

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate, schema  # noqa: E402


class SharedBinary(unittest.TestCase):
    def test_title_names_file_and_hash(self):
        ents = [schema.Entity(id=f"asset:{h}", type="asset", label=h) for h in ("A", "B")]
        ents.append(schema.Entity(id="ioc:h", type="ioc", label="16f41386" + "0" * 56, anomaly=10,
                                  first_seen="2026-06-01T10:00:00Z",
                                  attrs={"_assets": ["asset:A", "asset:B"], "ioc_kind": "hash",
                                         "source_name": "procdump64.exe"}))
        g = correlate.assemble("c", [(ents, [])], ["r1"])
        # floor low: one file whose copies each have their own row is a low cross-host row,
        # never "lateral tool transfer" (rules audit P29/X7)
        g = correlate.assemble("c", [(ents, [])], ["r1"], min_severity="low")
        rows = [f for f in g.findings if f.title.startswith("Same file")]
        self.assertEqual([f.title for f in rows], ["Same file procdump64.exe (sha256 16f41386…) on 2 hosts"])
        self.assertEqual(("low", []), (rows[0].severity, rows[0].mitre))


if __name__ == "__main__":
    unittest.main()
