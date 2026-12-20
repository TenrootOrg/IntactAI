"""Pytest wrapper for tests/agentic_routes_container.py: the agentic routes in a
throwaway container from the backend image (real Flask and every dependency the box
has, a fresh empty database, no network). Skips without docker or the image -- CI and a
bare checkout have neither. Nothing on a running box is touched.
"""
import os
import shutil
import subprocess
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _image():
    """INTACT_BACKEND_IMAGE, else the newest local intact-backend image."""
    if os.environ.get("INTACT_BACKEND_IMAGE"):
        return os.environ["INTACT_BACKEND_IMAGE"]
    try:
        out = subprocess.run(["docker", "image", "ls", "intact-backend", "--format", "{{.Repository}}:{{.Tag}}"],
                             capture_output=True, text=True, timeout=30).stdout.split()
    except Exception:                                    # noqa: BLE001
        return None
    return out[0] if out else None


class AgenticRoutesInContainer(unittest.TestCase):
    @unittest.skipIf(shutil.which("docker") is None, "docker is not installed")
    def test_routes_cards_read_tools_chat_and_deep(self):
        image = _image()
        if not image:
            self.skipTest("no intact-backend image here")
        r = subprocess.run(
            ["docker", "run", "--rm", "--network", "none",
             "-v", f"{_ROOT}/modules/backend:/src:ro", "-v", f"{_ROOT}/tests:/t:ro",
             "-w", "/src", "-e", "PYTHONPATH=/src", "--entrypoint", "python3", image,
             "/t/agentic_routes_container.py"],
            capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, f"route checks failed:\n{r.stdout[-4000:]}\n{r.stderr[-2000:]}")
        self.assertIn("ALL PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
