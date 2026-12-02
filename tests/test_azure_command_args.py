"""Azure DFIR-O365RC: values spliced into the shell=True docker command are shape-checked.

2026-12-02 audit: a start date of "01/01/2026$(id)" from POST /api/azure/scan (an
Operator) or a tenant id from PUT /api/config/cloud (an Admin) ran as root in the
backend, which holds the docker socket.
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")  # sigma_runner imports werkzeug; CI has none
from services.azure import dfir_o365rc as d  # noqa: E402

GUID = "11111111-2222-3333-4444-555555555555"


class Args(unittest.TestCase):
    def test_injection_is_refused_before_any_command(self):
        ok = dict(tenant="contoso.onmicrosoft.com", app_id=GUID,
                  start_date="2026-01-01T00:00:00Z", end_date="2026-01-02T00:00:00Z")
        bad = [dict(start_date="01/01/2026$(id)"), dict(end_date="01/01/2026' ; id #"),
               dict(tenant="x'$(id)'"), dict(app_id=GUID + "$(id)"), dict(start_date="")]
        for fn in (d.collect_azure_activity_logs, d.collect_unified_audit_log):
            for b in bad:
                with mock.patch.object(d, "is_available", return_value={"available": True}), \
                        mock.patch.object(d.subprocess, "run") as run, \
                        mock.patch.object(d.subprocess, "Popen") as popen, \
                        mock.patch.object(d.os, "makedirs"):
                    res = fn(**{**ok, **b}, logger=lambda *a, **k: None)
                self.assertFalse(res["success"], (fn.__name__, b))
                self.assertTrue(res["error"].startswith("Invalid"), res)
                run.assert_not_called()
                popen.assert_not_called()

    def test_real_values_pass(self):
        f = d._format_date_for_powershell
        self.assertIsNone(d._unsafe_args("contoso.onmicrosoft.com", GUID,
                                         f("2026-01-01T00:00:00Z"), f("2026-01-02T10:30:00.123+00:00")))
        self.assertIsNone(d._unsafe_args(GUID, GUID, "04/05/2026 00:00:00", "04/06/2026"))


if __name__ == "__main__":
    unittest.main()
