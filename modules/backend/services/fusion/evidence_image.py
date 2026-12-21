# Render only a verified primary record. The original evidence stays attached.
import io
import textwrap

from . import secret_args

# Pictures can leave the appliance in questionnaires. Avoid free-form payloads,
# credentials, tokens and command-line arguments.
_FIELDS = ("EventID", "EventId", "Timestamp", "Computer", "ComputerName", "Channel",
           "User", "UserName", "TargetUserName", "Image", "ParentImage", "ProcessName",
           "ProcessID", "SourceIp", "DestinationIp", "DestinationPort", "LogonType", "SHA256")


def source_record(finding, technical, rows):
    # The resolver can also return rows of related entities. Don't misattribute them.
    for ref, src in zip(finding.evidence or [], technical.get("sources") or []):
        if src.get("module") not in ("agentic", "velociraptor"):
            continue
        for row in rows:
            data = row.get("row")
            if not isinstance(data, dict) or not data or not row.get("artifact") or not row.get("run_id"):
                continue
            if not isinstance(row.get("row_index"), int) or row["row_index"] < 0:
                continue
            loc = f"{row['artifact']}/row={row['row_index']}"
            if ref.run_id != row["run_id"] or ref.locator != loc:
                continue
            fields = [(k, data[k]) for k in _FIELDS if isinstance(data.get(k), (str, int, float))]
            return {"id": finding.id, "title": finding.title, "time": technical.get("time"),
                    "host": technical.get("host"), "run": ref.run_id, "flow": src.get("flow"),
                    "client": src.get("client"), "artifact": row["artifact"], "row": row["row_index"],
                    "fields": fields[:8]}
    return None


def render_png(r):
    from PIL import Image, ImageDraw, ImageFont

    def font(size, face="DejaVuSans"):
        return ImageFont.truetype("/usr/share/fonts/truetype/dejavu/" + face + ".ttf", size)

    def wrap(v, width):
        return textwrap.wrap(" ".join(secret_args.hide(str(v))[0].split()), width,
                             max_lines=3, placeholder=" …")

    fields = [("Host", r["host"]), ("Event time", r["time"]), ("Run", r["run"]),
              ("Flow", r["flow"]), ("Client", r["client"]), ("Artifact", r["artifact"]),
              ("Row index", r["row"]), ("Finding", r["id"]), *r["fields"]]
    lines = [(k, wrap(v, 72)) for k, v in fields if v is not None and v != ""]
    title = wrap(r["title"], 42) or ["Event"]
    height = 187 + 44 * len(title) + sum(26 + 30 * len(parts) for _, parts in lines)
    image = Image.new("RGB", (1280, height), "#101722")
    draw = ImageDraw.Draw(image)
    label, body = font(21, "DejaVuSans-Bold"), font(22, "DejaVuSansMono")
    draw.rectangle((0, 0, 1280, 6), fill="#ed607a")
    draw.text((44, 32), "INTACT   /   EVIDENCE     •     RENDERED RECORD", font=label, fill="#8fc8ff")
    y = 80
    for line in title:
        draw.text((44, y), line, font=font(34, "DejaVuSans-Bold"), fill="#ffffff")
        y += 44
    y += 18
    for key, parts in lines:
        draw.line((44, y, 1236, y), fill="#354252")
        draw.text((44, y+12), key, font=label, fill="#aac5df")
        for part in parts:
            draw.text((252, y+12), part, font=body, fill="#eef4fd")
            y += 30
        y += 26
    draw.text((44, y+20), "Derived from the linked record. Verify the original for full details. Not a screenshot.",
              font=font(20), fill="#bcc9da")
    stream = io.BytesIO()
    image.save(stream, format="PNG", optimize=True)
    stream.seek(0)
    return stream
