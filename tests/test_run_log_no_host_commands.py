"""The analyst's run log carries sentences, not host commands (C-058).

The Timesketch run log echoed "$ docker exec intact_velociraptor sh -c 'ls ...'",
"$ docker cp ...", "$ docker run ... log2timeline ..." and "$ docker run ... pinfo",
plus a "$ timesketch_import_client..." pseudo-command. Those go to the backend's
stdout now (support reads them in `docker logs`); log() feeds the run log.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ("velociraptor_service.py", "plaso_service.py", "kape_upload_service.py", "timesketch_service.py")


class NoCommandEchoInTheRunLog(unittest.TestCase):
    def test_no_dollar_prefixed_log_line(self):
        for name in FILES:
            with open(os.path.join(ROOT, "modules/backend/services", name)) as fh:
                src = fh.read()
            self.assertIsNone(re.search(r'\blog\(\s*f?["\']\$ ', src), name)


if __name__ == "__main__":
    unittest.main()
