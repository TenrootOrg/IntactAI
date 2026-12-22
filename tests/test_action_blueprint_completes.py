"""A blueprint that only does something on the endpoint (installs Sysmon) returns
nothing Case Analysis reads. QA, 2026-12-21: the install worked, the run said failed.
Runs the real run_agentic_pipeline and poll loop; only Velociraptor is faked."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "modules", "backend"))
os.environ.setdefault("INTACT_STORAGE_BASE", tempfile.mkdtemp())
import _optional_deps  # noqa: E402,F401

from services.agentic.collectors import _stream  # noqa: E402
from services.agentic.pipeline import _runners  # noqa: E402

INSTALL = "Windows.Sysinternals.SysmonInstall"      # no mapper reads it
PSLIST = "Windows.System.Pslist"                    # Case Analysis reads it


class ActionBlueprint(unittest.TestCase):

    def run_blueprint(self, artifacts, sources, status=("FINISHED", None), clients=1):
        """`sources`: per client, the artifacts that returned something."""
        logs, ended = [], []
        flows = [{"client_id": f"C.{i}", "hostname": f"h{i}", "flow_id": f"F.{i}"} for i in range(clients)]
        log = lambda rid, msg, lvl="info": logs.append((lvl, msg))
        patches = [
            mock.patch.object(_runners, "add_log_to_run", log),
            mock.patch.object(_runners, "update_run_status", lambda rid, s, **k: ended.append(s)),
            mock.patch.object(_runners, "_start_watchdog", mock.Mock()),
            mock.patch.object(_runners, "_update_phase", mock.Mock()),
            mock.patch.object(_runners, "is_cancelled", lambda rid: False),
            mock.patch.object(_runners, "mutate_run_details", mock.Mock()),
            mock.patch.object(_runners, "persist_pipeline_artifacts", mock.Mock()),
            mock.patch.object(_runners, "get_agentic_blueprint",
                              lambda b: {"name": "bp", "artifacts": artifacts, "settings": {}}),
            mock.patch.object(_runners, "create_collections", lambda *a, **k: flows),
            mock.patch.object(_stream, "add_log_to_run", log),
            mock.patch.object(_stream, "setup_velociraptor_connection", mock.Mock()),
            mock.patch.object(_stream, "api_pb2_grpc", mock.Mock()),
            mock.patch.object(_stream, "enumerate_flow_sources",
                              lambda stub, cid, fid: sources[int(fid.split(".")[1])]),
            mock.patch.object(_stream, "query_artifact_results", lambda *a, **k: []),
            mock.patch.object(_stream, "check_flow_status", lambda *a: status),
            mock.patch.object(_stream.time, "sleep", lambda s: None),
        ]
        with contextlib.ExitStack() as st, contextlib.redirect_stdout(io.StringIO()):
            for p in patches:
                st.enter_context(p)
            _runners.run_agentic_pipeline("run_1", "bp", [f["client_id"] for f in flows], 5)
        return ended[-1], logs

    def test_an_install_that_worked_is_completed(self):
        status, logs = self.run_blueprint([INSTALL], [[INSTALL]])
        self.assertEqual(status, "completed", logs)
        self.assertFalse([m for lvl, m in logs if lvl == "error"])

    def test_it_says_how_many_clients_returned_a_result(self):
        status, logs = self.run_blueprint([INSTALL], [[INSTALL], []], clients=2)
        self.assertEqual(status, "completed")
        self.assertTrue([m for _, m in logs if "1 of 2 client(s)" in m], logs)

    def test_an_install_that_returned_nothing_still_fails(self):
        self.assertEqual(self.run_blueprint([INSTALL], [[]])[0], "failed")

    def test_missing_evidence_still_fails(self):
        # The install answered, the process list Case Analysis wanted did not.
        self.assertEqual(self.run_blueprint([INSTALL, PSLIST], [[INSTALL]])[0], "failed")

    def test_a_flow_error_still_fails(self):
        status, logs = self.run_blueprint([INSTALL], [[INSTALL]],
                                          status=("ERROR", {"status_text": "access denied"}))
        self.assertEqual(status, "failed")
        self.assertTrue([m for _, m in logs if "access denied" in m])


if __name__ == "__main__":
    unittest.main()
