"""Every report and export says who owns the case and which release wrote it (2026-12-02)."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
try:
    import markdown  # noqa: F401  -- the container has it; a dev box may not
except ImportError:
    import types
    sys.modules["markdown"] = types.ModuleType("markdown")
from services.engagement import pdf, templates  # noqa: E402
from services.fusion import case_bundle, store  # noqa: E402


class OwnerAndVersion(unittest.TestCase):
    def test_the_cover_carries_both_and_the_pdf_cover_reads_them(self):
        md = templates.cover_block("Case", "2026-12-02 10:00 UTC", [], owner="nof",
                                   product_version="intact-20261199", include_workflows=False)
        self.assertIn("**Case owner:** nof", md)
        self.assertIn("**Intact.AI version:** intact-20261199", md)
        meta = pdf._extract_cover_meta(md + "\n\n## 1. Body\n")
        self.assertEqual(("nof", "intact-20261199"), (meta["owner"], meta["product_version"]))

    def test_no_owner_no_owner_line(self):
        md = templates.cover_block("Case", "t", [], include_workflows=False)
        self.assertNotIn("Case owner", md)
        self.assertEqual("", pdf._extract_cover_meta(md)["owner"])

    def test_the_report_body_is_stamped_under_its_title_once(self):
        with mock.patch.object(case_bundle, "display_version", lambda: "intact-20261199"):
            r = store._with_stamp("# Incident Case Report — X\n_Scope: 3 host(s)_\n", {"case_owner": " nof "})
            self.assertEqual(r.splitlines()[:3], ["# Incident Case Report — X", "",
                                                  "_Case owner: nof · Intact.AI version: intact-20261199_"])
            self.assertEqual(r, store._with_stamp(r, {"case_owner": "nof"}), "never twice")
            self.assertIn("_Intact.AI version: intact-20261199_", store._with_stamp("# T\nbody", {}))

    def test_no_report_yet_stays_empty(self):
        self.assertEqual("", store._with_stamp("", {"case_owner": "nof"}))

    def test_a_hand_deployed_backend_is_named(self):
        with mock.patch.object(case_bundle, "product_version", lambda: "intact-20261118"), \
                mock.patch.dict(os.environ, {"BACKEND_VERSION": "main-abc"}):
            self.assertEqual("intact-20261118 (backend main-abc)", case_bundle.display_version())
        with mock.patch.object(case_bundle, "product_version", lambda: "intact-20261118"), \
                mock.patch.dict(os.environ, {"BACKEND_VERSION": "intact-20261118"}):
            self.assertEqual("intact-20261118", case_bundle.display_version())

    def test_the_activity_log_download_says_both(self):
        html = open(os.path.join(ROOT, "modules/nginx/html/cases.html"), encoding="utf-8").read()
        body = html[html.index("async function logDownload"):][:900]
        self.assertIn("# Case owner: ", body)
        self.assertIn("# Intact.AI version: ", body)


if __name__ == "__main__":
    unittest.main()
