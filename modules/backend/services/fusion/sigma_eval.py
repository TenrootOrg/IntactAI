"""The Sigma rules that the engine runs over every row of a log (rust/fusion_rs/src/sigma): where they are.

Which rules run on a row is decided by the row's own shape (sigma/profiles.rs): a proxy rule only on proxy rows, an
Okta rule only on Okta rows -- a coincidental field name in another product's log must never fire it. A rule that the
engine cannot evaluate exactly (a placeholder, an unknown modifier) is skipped, never guessed at."""
import os

_APP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Splunk Security Content detections translated to Sigma and proved on their own
# attack_data recordings (scripts/dev/escu_to_sigma.py, escu_prove.py). Bundled in
# the image, so they run where /opt/sigma-rules is not installed too.
BUNDLED = os.path.join(_APP, "config", "sigma-escu")
# SigmaHQ: the copy baked into the image (SIGMA_RULES_DIR, pinned with the release,
# there offline too), else an older box's /opt/sigma-rules clone.
SIGMAHQ = next((d for d in (os.getenv("SIGMA_RULES_DIR"), "/opt/sigma-rules")
                if d and os.path.isdir(os.path.join(d, "rules"))), "/opt/sigma-rules")
# Our own AWS CloudTrail rules (exposure, privilege escalation, persistence, exfiltration,
# tampering + count rules), scored on real attack recordings; their intact.* fields come
# from rust/fusion_rs/src/columns/cloudtrail.rs (2026-10-26).
AWS_BUNDLED = os.path.join(_APP, "config", "sigma-aws")
# Azure / Entra / Microsoft 365: one rule per act, read from rust/fusion_rs/src/columns/cloud_audit.rs's facts.
AZURE_BUNDLED = os.path.join(_APP, "config", "sigma-azure")
# Google Cloud, Kubernetes, Google Workspace: from rust/fusion_rs/src/columns/gcp_audit.rs's facts.
GCP_BUNDLED = os.path.join(_APP, "config", "sigma-gcp")
# Firewalls, VPN gateways, proxies, web application firewalls: from rust/fusion_rs/src/columns/network_audit.rs's facts.
NETWORK_BUNDLED = os.path.join(_APP, "config", "sigma-network")
# Servers, containers and applications: from rust/fusion_rs/src/columns/server_log.rs's facts.
LINUX_BUNDLED = os.path.join(_APP, "config", "sigma-linux")
# Databases, Kubernetes events, more of Google Cloud: from rust/fusion_rs/src/columns/db_log.rs and columns/gcp_audit.rs.
CLOUD_BUNDLED = os.path.join(_APP, "config", "sigma-cloud")
# SaaS and sign-in products: from rust/fusion_rs/src/columns/saas_audit.rs's facts.
SAAS_BUNDLED = os.path.join(_APP, "config", "sigma-saas")
RULE_DIRS = (os.path.join(SIGMAHQ, "rules"), os.path.join(SIGMAHQ, "rules-emerging-threats"), BUNDLED, AWS_BUNDLED,
             AZURE_BUNDLED, GCP_BUNDLED, NETWORK_BUNDLED, LINUX_BUNDLED, CLOUD_BUNDLED,
             SAAS_BUNDLED)
DEMOTE = os.path.join(os.path.dirname(BUNDLED), "sigma_demote.yaml")   # SigmaHQ rules noisy on benign data
MIN_LEVEL = "medium"                 # below it a rule is context, never a detection


def where() -> tuple:
    return [str(d) for d in RULE_DIRS], DEMOTE, BUNDLED, MIN_LEVEL
