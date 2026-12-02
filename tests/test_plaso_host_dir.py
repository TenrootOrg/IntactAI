"""Plaso's scratch folder lives under <install>/data/tmp/plaso on the host, not /tmp.

2026-12-02 audit: /tmp/plaso sat in world-writable /tmp and was mounted read-write
into the root backend and every Plaso container, so another local user could
pre-create or symlink it and read or swap evidence. The backend still sees it at
/tmp/plaso; the compose mount and the `docker run -v` of Plaso must name the same
host folder.
"""
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import config  # noqa: E402
from services import proc  # noqa: E402


class PlasoHostDir(unittest.TestCase):
    def test_container_paths_map_to_the_data_folder(self):
        with mock.patch.object(proc, "HOST_PATH", "/srv/intact"):
            f = config.plaso_host_path
            self.assertEqual(f("/tmp/plaso"), "/srv/intact/data/tmp/plaso")
            self.assertEqual(f("/tmp/plaso/kape_upload_x/C"), "/srv/intact/data/tmp/plaso/kape_upload_x/C")
            self.assertEqual(f("/tmp/plasoX"), "/tmp/plasoX")        # not under it: unchanged

    def test_compose_mounts_the_same_folder_and_not_tmp(self):
        with open(os.path.join(ROOT, "modules/backend/docker-compose.yaml")) as fh:
            compose = fh.read()
        mounts = re.findall(r"^\s*-\s*(\S+):/tmp/plaso\s*$", compose, re.M)
        self.assertEqual(mounts, ["${INTACT_HOST_PATH:-/home/tenroot/intact}/data/tmp/plaso"])


if __name__ == "__main__":
    unittest.main()
