"""Every module's client list can be refreshed in place.

The Velociraptor collection, Timesketch, Memory and Scheduler pickers all use
one component, js/utils/client-manager.js, and none could reload the fleet: a
client enrolled or brought online after the page opened was invisible until a
full page reload. tests/client_manager_refresh.js runs the real component
against a fake page and checks that a refresh keeps facets, search and
selection, drops clients that no longer exist, never wipes the list on a
failure, and ignores repeat clicks.
"""

import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(ROOT, "modules", "nginx", "html")


class ClientListRefresh(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_component_refreshes_safely(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "client_manager_refresh.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)

    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_a_big_selection_asks_first_and_counts_hidden_clients(self):
        """Every online client used to be pre-selected: on a 1,000-endpoint fleet one
        click started a collection on all of them. Nothing is pre-selected now, and
        "Select all" still asks first. Runs the real component in jsdom."""
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "client_picker_confirm.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 77:
            self.skipTest("jsdom is not installed")
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)

    def test_every_client_picker_uses_the_shared_component(self):
        """A picker built another way would not get the button."""
        js = os.path.join(HTML, "js")
        users = set()
        for dirpath, _dirs, files in os.walk(js):
            for name in files:
                if name.endswith(".js") and "client-manager" not in name:
                    with open(os.path.join(dirpath, name), encoding="utf-8") as f:
                        if "new ClientManager(" in f.read():
                            users.add(name)
        for expected in ("blueprints-forensics.js", "timesketch.js", "memory.js", "scheduler.js"):
            self.assertIn(expected, users)

    def test_refresh_sits_beside_select_all_in_every_multi_select_picker(self):
        """Reported: the button was in the component's own bar, which only appears
        once the list has loaded, so nobody saw it while "Loading clients..." was up."""
        pickers = {
            os.path.join(HTML, "partials", "velociraptor.html"): "forensicsClientManager.refresh(this)",
            os.path.join(HTML, "partials", "timesketch.html"): "timesketchClientManager.refresh(this)",
            os.path.join(HTML, "index.html"): "schedulerClientManager.refresh(this)",
        }
        for path, call in pickers.items():
            with open(path, encoding="utf-8") as f:
                src = f.read()
            self.assertIn(call, src, path)
            # The select buttons are in one row above the list (client-manager.js): a header
            # "Select All" that ignored the filter stood beside "Select all matching".
            around = src[src.index(call):src.index(call) + 600]
            self.assertNotIn("Select All", around, path)

    def test_the_velociraptor_page_does_not_wait_for_blueprints_before_clients(self):
        with open(os.path.join(HTML, "js", "blueprints-forensics.js"), encoding="utf-8") as f:
            src = f.read()
        body = src[src.index("async function initForensicsTab"):src.index("async function loadForensicsHuntLabels")]
        self.assertLess(body.index("forensicsClientManager.load()"), body.index("await loadBlueprints('forensics')"))

    def test_the_browser_loads_the_new_version(self):
        with open(os.path.join(HTML, "index.html"), encoding="utf-8") as f:
            m = re.search(r"js/utils/client-manager\.js\?v=(\d+)", f.read())
        self.assertIsNotNone(m)
        self.assertGreaterEqual(int(m.group(1)), 8)

    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_scheduler_lists_offline_clients_with_a_red_note(self):
        # QA 2026-11-08: with every client offline the scheduler's picker was empty
        # (online-only), so a Timesketch or collector schedule could not be made.
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "client_picker_offline_note.js"), ROOT],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
