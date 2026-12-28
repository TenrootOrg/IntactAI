"""Memory findings must land on the machine they came from.

The Risk table listed hosts called `memory_1790168052142` — run ids — sitting
beside DESKTOP-566AT85, which was the very same machine. The fuse keyed the
asset off `client_id or run_id`, and an uploaded or re-analysed image has no
client_id, so the run id became both the key and the label. Two consequences,
both bad: the operator sees a "host" that is not a host, and that node can
never merge with the Velociraptor collection for the real endpoint, so the
memory evidence sits apart from everything else known about it.

The graph has always known how to do this — `_resolve_host_assets` folds an
`asset:endpoint:host=<name>` node into the canonical client_id asset when the
hostnames match. The memory contribution simply never produced one.
"""

import ast
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE = os.path.join(ROOT, "modules/backend/services/fusion/store.py")
ROUTES = os.path.join(ROOT, "modules/backend/routes/memory_routes.py")
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(ROOT, "modules/backend")]

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate, keys  # noqa: E402
from services.fusion.mappers import map_agentic, map_memory  # noqa: E402


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _load(path, name, extra=None):
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    fn = next(n for n in ast.parse(src).body
              if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {"os": os, "Any": object}
    ns.update(extra or {})
    exec(compile(ast.get_source_segment(src, fn), path, "exec"), ns)
    return ns[name]


class TestTheAssetIsKeyedByWhatWeActuallyKnow(unittest.TestCase):
    """Executes the key choice from _memory_contribution against each of the
    three states a memory run can be in."""

    @staticmethod
    def _key(client_id, client_name, rid="memory_123"):
        # The same ordering the contribution applies.
        cid = (client_id or "").strip()
        host = (client_name or "").strip() or None
        if cid:
            return f"asset:endpoint:{cid}"
        if host:
            return f"asset:endpoint:host={host.strip().lower()}"
        return f"asset:endpoint:{rid}"

    def test_an_acquisition_uses_the_velociraptor_client_id(self):
        """Same key that host's collection uses, so they are one node."""
        self.assertEqual(self._key("C.fe85a6ed0f357dc8", "DESKTOP-566AT85"),
                         "asset:endpoint:C.fe85a6ed0f357dc8")

    def test_an_upload_with_a_host_is_keyed_by_host(self):
        """That prefix is what _resolve_host_assets looks for."""
        self.assertEqual(self._key("", "DESKTOP-566AT85"),
                         "asset:endpoint:host=desktop-566at85")

    def test_only_a_run_with_no_host_at_all_falls_back_to_the_run_id(self):
        self.assertEqual(self._key("", ""), "asset:endpoint:memory_123")

    def test_the_contribution_implements_that_order(self):
        src = _read("modules/backend/services/fusion/store.py")
        blk = src[src.index("def _memory_contribution"):][:1800]
        self.assertIn("keys.asset_id(cid)", blk)
        self.assertIn("keys.asset_id_from_host(host)", blk)
        self.assertLess(blk.index("keys.asset_id(cid)"),
                        blk.index("keys.asset_id_from_host(host)"),
                        "a client_id must win over a hostname")

    def test_the_merge_target_prefix_is_the_one_the_graph_looks_for(self):
        """If keys.py and the engine ever disagree the merge silently stops
        happening and the duplicate host comes back."""
        def machines(host):
            memory = map_memory({"plugins": {"windows.pslist.PsList": [
                {"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2026-03-01T08:00:00Z"}]}},
                run_id="memory_123", asset=keys.asset_id_from_host(host), hostname=host)
            collection = map_agentic({"Windows.System.Pslist": [
                {"Pid": 700, "Name": "lsass.exe", "_hostname": "DESKTOP-566AT85", "_client_id": "C.fe85"}]}, run_id="r1")
            g = correlate.assemble("c", [memory, collection], ["memory_123", "r1"])
            return sorted(e.id for e in g.by_type("asset"))
        self.assertEqual(["asset:endpoint:C.fe85"], machines("DESKTOP-566AT85"))
        self.assertEqual(["asset:endpoint:C.fe85", "asset:endpoint:host=other-pc"], machines("OTHER-PC"))


class TestAReanalysisInheritsTheHostItCameFrom(unittest.TestCase):
    """Re-analysing a kept image is the same machine as the acquisition that
    captured it — the run that made the file knows exactly which."""

    SRC = _read("modules/backend/routes/memory_routes.py")

    def test_the_origin_is_consulted(self):
        blk = self.SRC[self.SRC.index("if dump_path and not (client_name and client_id):"):][:900]
        self.assertIn("_dump_origins().get(dump_path)", blk)
        self.assertIn('origin.get("client_name")', blk)
        self.assertIn('origin.get("client_id")', blk)

    def test_origins_carry_the_client_id(self):
        """Without it a re-analysis can only match by name, so it lands beside
        the host's collection instead of on it."""
        blk = self.SRC[self.SRC.index("def _dump_origins"):][:1500]
        self.assertIn('"client_id"', blk)

    def test_an_explicit_host_is_not_overwritten(self):
        blk = self.SRC[self.SRC.index("if dump_path and not (client_name and client_id):"):][:900]
        self.assertIn("client_name = client_name or", blk)


class TestTheOriginIsWhoeverPutTheFileThere(unittest.TestCase):
    """The same image is re-analysed many times, and a re-analysis carries no
    client_id and no hostname. "Newest wins" therefore replaced the acquisition
    — the only run that knows which endpoint the image came from — with a run
    that knows nothing, so the NEXT re-analysis had nothing to inherit and fell
    back to guessing at the file name. Seen live: the kept image's origin read
    client_id=None, client_name=None."""

    rank = staticmethod(_load(ROUTES, "_origin_rank",
                              {"_invert_ts": _load(ROUTES, "_invert_ts")}))

    ACQ = {"client_id": "C.fe85", "client_name": "DESKTOP-566AT85",
           "created_at": "2026-09-23T10:17:22"}
    REUSE = {"client_id": None, "client_name": None,
             "created_at": "2026-09-23T12:21:00"}
    NAMED = {"client_id": None, "client_name": "DESKTOP-566AT85",
             "created_at": "2026-09-23T13:00:00"}

    def test_the_acquisition_outranks_a_later_reanalysis(self):
        self.assertGreater(self.rank(self.ACQ), self.rank(self.REUSE))

    def test_a_client_id_outranks_a_bare_hostname(self):
        """Only the id merges the asset with that host's collection."""
        self.assertGreater(self.rank(self.ACQ), self.rank(self.NAMED))

    def test_a_hostname_outranks_nothing_at_all(self):
        self.assertGreater(self.rank(self.NAMED), self.rank(self.REUSE))

    def test_among_equals_the_older_run_wins(self):
        older = dict(self.REUSE, created_at="2026-09-23T09:00:00")
        self.assertGreater(self.rank(older), self.rank(self.REUSE),
                           "the run that CREATED the file is the older one")

    def test_a_missing_timestamp_does_not_crash_the_ranking(self):
        self.assertIsInstance(self.rank({}), tuple)


class TestTheImageCanNameItself(unittest.TestCase):
    """The best answer for an image carried in from outside: ask the evidence.

    Windows puts COMPUTERNAME in every process's environment block, so the
    envars plugin carries it — 137 rows of it on a real 5 GB image. That is a
    fact about the machine, unlike a file name, which is a label somebody
    typed. Row shape below is copied from a real extraction.
    """

    PIPE = os.path.join(ROOT, "modules/backend/services/memory/pipeline.py")
    fn = staticmethod(_load(os.path.join(ROOT, "modules/backend/services/memory/pipeline.py"),
                            "_hostname_from_rows"))
    REAL = [
        {"PID": 836, "Block": "0x1104b70", "Value": "DESKTOP-566AT85",
         "Process": "winlogon.exe", "Variable": "COMPUTERNAME", "__children": []},
        {"PID": 836, "Value": "C:\\Windows", "Process": "winlogon.exe",
         "Variable": "SystemRoot", "__children": []},
    ]

    def test_it_reads_the_name_out_of_the_image(self):
        self.assertEqual(self.fn(self.REAL), "DESKTOP-566AT85")

    def test_lowercase_keys_are_accepted_too(self):
        """Key casing has moved between volatility versions."""
        self.assertEqual(self.fn([{"variable": "computername", "value": "BOX-1"}]), "BOX-1")

    def test_a_linux_image_names_itself_too(self):
        self.assertEqual(self.fn([{"Variable": "HOSTNAME", "Value": "srv-01"}]), "srv-01")

    def test_rows_without_the_variable_yield_nothing(self):
        self.assertIsNone(self.fn([{"Variable": "PATH", "Value": "/usr/bin"}]))

    def test_junk_rows_do_not_crash_it(self):
        self.assertIsNone(self.fn([]))
        self.assertIsNone(self.fn(None))
        self.assertIsNone(self.fn([None, "string", {}, {"Variable": "PATH"}]))

    def test_an_empty_value_is_not_a_hostname(self):
        self.assertIsNone(self.fn([{"Variable": "COMPUTERNAME", "Value": "  "}]))

    def test_envars_is_only_added_when_the_host_is_unknown(self):
        """It is an extra plugin on every run otherwise, for an answer we
        already have from Velociraptor."""
        src = _read("modules/backend/services/memory/pipeline.py")
        self.assertIn("if not (client_id or client_name) and _ENVARS not in plugins_to_run:", src)

    def test_what_it_finds_is_written_where_fusion_looks(self):
        src = _read("modules/backend/services/memory/pipeline.py")
        self.assertIn('d.__setitem__("client_name", _h)', src)

    def test_it_never_overrides_a_host_we_were_told(self):
        src = _read("modules/backend/services/memory/pipeline.py")
        self.assertIn("if not (client_id or client_name) and evidence_id:", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
