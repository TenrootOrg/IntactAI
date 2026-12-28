"""Raw module output -> (entities, relationships). The mappers are in rust/fusion_rs/src: map_agentic, map_other."""
from .. import native

# The artifacts that fusion supports (mapped + tested), base names in lower case: rust/fusion_rs/src/map_agentic/text.rs.
# Decoupled from blueprints ON PURPOSE: fusion ingests ONLY these, whatever a collection, a hunt or an offline import
# happens to contain -- no raw Velociraptor data ever enters the graph.
SUPPORTED_ARTIFACTS = frozenset(() if isinstance(native.lib, native._Missing) else native.lib._supported_artifacts())


def artifact_base(name) -> str:
    """The base artifact name of a collected-data key: without an 'All ' export prefix and a '/SubSource' suffix."""
    n = str(name or "")
    if n[:4].lower() == "all ":
        n = n[4:]
    return n.split("/")[0].strip().lower()


def map_agentic(collected, *, run_id, hostnames=None, collected_at=None):
    rows = {k: list(v or ()) for k, v in (collected or {}).items()}
    (ents, rels, _), _ = native.run("_map_agentic", rows, run_id, hostnames, collected_at)
    return ents, rels


def map_external(collected, *, run_id, data_type, label):
    return native.map_external(collected, run_id, data_type, label)


def map_cloud(findings, *, run_id, provider="cloud", account=None, context=None, alias=None):
    return native.run("_map_cloud", findings, run_id, provider, account, context, alias)[0]


def map_memory(payload, *, run_id, asset, hostname=None):
    return native.run("_map_memory", payload, run_id, asset, hostname)


def map_timesketch(events, *, run_id, asset, hostname=None):
    return native.run("_map_timesketch", events, run_id, asset, hostname)


def parse_details(text) -> dict:
    """The "key: value ¦ key: value" text of a Hayabusa/SIGMA detection, with its keys in lower case."""
    return native.lib._parse_details(text) if isinstance(text, str) else {}


def cut_by_delimiter(text) -> bool:
    """The text may end where the attacker's own " ¦ " says: a key is in it two times."""
    return isinstance(text, str) and native.lib._cut_by_delimiter(text)
