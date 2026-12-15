"""What a chunked (tus) upload was sent for.

Kept out of services/fusion/: any change there re-maps every case on its next fuse.
"""
import json
import os
import re


def upload_purpose(upload_id, uploads_dir):
    """The purpose a chunked upload was sent for ("velociraptor", "case_file", ...), or
    None when there is no such upload. The id is tusd's hex name, checked so it can
    never point outside the upload dir."""
    if not re.fullmatch(r"[0-9a-f]{16,64}", str(upload_id or "")):
        return None
    try:
        with open(os.path.join(uploads_dir, upload_id) + ".info") as fh:
            return (json.load(fh).get("MetaData") or {}).get("purpose") or ""
    except (OSError, ValueError, TypeError):
        return None
