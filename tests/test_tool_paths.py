"""The web tools are paths on 443: nginx rewrites the addresses in their pages.

Those rules match text inside each tool, so another version can need other rules. This
fails when a pinned version is not the one the paths were checked with. Then: run the new
version behind nginx.conf, open its main pages signed in, look for requests outside its
path (/kibana/, /iris/, ...) in the browser, correct nginx.conf, and set VERIFIED.
"""
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERIFIED = {"elk": "9.6.0", "iris": "v2.4.29", "portainer": "2.45.5",
            "timesketch": "20261014", "volweb": "3.16.0"}
# The rules that hang on one exact piece of a tool's script: (image, folder, texts).
ANCHORS = {
    "volweb": ("forensicxlab/volweb-frontend:3.16.0", "/usr/share/nginx/html",
               ["let{basename:e,children:n,future:o,window:a}"]),
    "timesketch": ("us-docker.pkg.dev/osdfir-registry/timesketch/timesketch:20261014", "/opt/venv/lib/python*/site-packages/timesketch/frontend*/dist",
                   ['mode:"history",routes', 'replace("/sketch/"']),
}


def _read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as fh:
        return fh.read()


class ToolPaths(unittest.TestCase):
    def test_pinned_versions_are_the_checked_ones(self):
        pins = dict(re.findall(r"^(\w+):\s*'?([^'\s#]+)", _read("versions.yaml"), re.M))
        self.assertEqual(VERIFIED, {k: pins.get(k) for k in VERIFIED}, __doc__)

    def test_dashboard_opens_the_paths_nginx_serves(self):
        js, conf = _read("modules/nginx/html/js/stores/app.js"), _read("modules/nginx/config/nginx.conf")
        block = js[js.index("window.services = {"):js.index("window.defaultConfig")]
        self.assertNotIn("port:", block)
        paths = dict(re.findall(r"(\w+): \{ path: '([^']+)'", block))
        self.assertEqual({"velociraptor", "kibana", "portainer", "iris", "timesketch", "volweb"}, set(paths))
        for path in paths.values():
            self.assertRegex(conf, r"location (= )?%s \{" % re.escape(path))

    def test_anchors_are_in_the_images(self):
        if not shutil.which("docker"):
            self.skipTest("no docker")
        conf = _read("modules/nginx/config/nginx.conf")
        missing = []
        for tool, (image, folder, texts) in ANCHORS.items():
            for text in texts:
                self.assertIn("sub_filter '" + text + "'", conf)
            if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
                missing.append(image)
                continue
            for text in texts:
                r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", image,
                                    "-c", f'grep -rqF "$1" {folder}', "sh", text],
                                   capture_output=True, timeout=60)
                self.assertEqual(0, r.returncode, f"{tool}: {text!r} is not in {image}")
        if missing:
            self.skipTest("not on this machine: " + ", ".join(missing))


if __name__ == "__main__":
    unittest.main()
