#!/usr/bin/env python3
"""Amazon Bedrock as a Case Analysis / agentic model provider (Claude models).

For a customer whose data must stay in their own AWS account. Bedrock serves
Claude through the Messages API, so the call is the `claude` provider's own
(anthropic.AnthropicBedrock is the same client, signed with SigV4). What is
Bedrock-specific lives here:

  keys     an IAM access key id + secret (stored as online_llm.api_key, so the
           existing masking, export redaction and import protection cover it),
           and optionally a session token for temporary (STS) credentials
  default  no keys: boto3's default chain -- an EC2 instance role, ECS task
           role, or AWS_* environment variables in the backend container

The `model` is a Bedrock model id or inference-profile id
(us.anthropic.claude-sonnet-4-5-20250929-v1:0, an ARN of a system profile...).
The Claude model named inside it prices the call and sets the context and
output caps; an id that names none (an application profile ARN) gets neither.

Nothing here logs or returns a secret.
"""

import re
from typing import Optional

PROVIDER = "bedrock"
# Bedrock models whose model card lists Chat Completions (gpt-oss, Qwen3, DeepSeek
# V3.x ...; AWS's API-compatibility table: not Llama, not most Mistral) through
# Bedrock's OpenAI-compatible Chat Completions on bedrock-runtime, signed in with a
# Bedrock API key sent as the Bearer token (online_llm.api_key).
# shortcut: Bedrock API key only, no SigV4 here (the OpenAI SDK cannot sign); add
# an httpx auth hook if a customer cannot issue API keys.
# shortcut: bedrock-runtime only, so models served only on bedrock-mantle
# (https://bedrock-mantle.<region>.api.aws/v1) are out of reach; add it as a
# choice when a customer needs one of them.
OPENAI_PROVIDER = "bedrock-openai"
DEFAULT_REGION = "us-east-1"

# The SDK builds https://bedrock-runtime.<region>.amazonaws.com from this, and in
# `default` mode signs with the box's own role: only a real region shape may pass.
_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d{1,2}$")
_ACCESS_KEY_RE = re.compile(r"^[A-Z0-9]{16,128}$")
# anthropic.claude-sonnet-4-5-20250929-v1:0, with an optional geo prefix (us./eu./
# apac./global.) and an optional ARN in front. Group 1 is the Claude model id.
_MODEL_RE = re.compile(r"(?:^|[/.])anthropic\.(claude-[a-z0-9-]+?)(?:-v\d+(?::\d+)?)?$")
_DATE_RE = re.compile(r"-\d{8}$")


class BedrockConfigError(ValueError):
    """What the operator has to fix in Settings -> AI (shown as is)."""


def auth_mode(cfg: dict) -> str:
    return "default" if str((cfg or {}).get("bedrock_auth") or "").lower() == "default" else "keys"


def region(cfg: dict) -> str:
    r = str((cfg or {}).get("bedrock_region") or "").strip().lower() or DEFAULT_REGION
    if not _REGION_RE.match(r):
        raise BedrockConfigError(f"'{r}' is not an AWS region like us-east-1.")
    return r


def configured(cfg: dict) -> bool:
    """Has the operator filled in what this sign-in mode needs? (Whether AWS
    accepts it is the real call's business.)"""
    cfg = cfg or {}
    if auth_mode(cfg) == "default":
        return True
    return bool(str(cfg.get("bedrock_access_key_id") or "").strip()
                and str(cfg.get("api_key") or "").strip())


def same_resource(a: dict, b: dict) -> bool:
    """Would a secret saved with config `b` be used as config `a` says? A masked
    secret means "keep the saved one"; only while the access key id it belongs
    to and the region are the saved ones."""
    def where(cfg):
        cfg = cfg or {}
        try:
            return [region(cfg), str(cfg.get("bedrock_access_key_id") or "").strip()]
        except BedrockConfigError:
            return None
    wa = where(a)
    return wa is not None and wa == where(b)


def client(cfg: dict, timeout: float):
    """An anthropic.AnthropicBedrock for this config."""
    import anthropic
    cfg = cfg or {}
    kw = {"aws_region": region(cfg), "timeout": timeout}
    if auth_mode(cfg) == "keys":
        key_id = str(cfg.get("bedrock_access_key_id") or "").strip()
        secret = str(cfg.get("api_key") or "").strip()
        if not (key_id and secret):
            raise BedrockConfigError("Set the AWS access key ID and secret access key, "
                                     "or sign in with the AWS default credentials instead.")
        if not _ACCESS_KEY_RE.match(key_id):
            raise BedrockConfigError("The access key ID looks like AKIA... or ASIA..., letters and digits only.")
        kw.update(aws_access_key=key_id, aws_secret_key=secret,
                  aws_session_token=str(cfg.get("bedrock_session_token") or "").strip() or None)
    return anthropic.AnthropicBedrock(**kw)


def claude_model(model_id, dated=False) -> Optional[str]:
    """The Claude model a Bedrock id names, in the direct API's form:
    us.anthropic.claude-sonnet-4-5-20250929-v1:0 -> claude-sonnet-4-5 (with
    dated=True, claude-sonnet-4-5-20250929). None when the id names no Claude model."""
    m = _MODEL_RE.search(str(model_id or "").strip().lower())
    if not m:
        return None
    return m.group(1) if dated else _DATE_RE.sub("", m.group(1))


def openai_base_url(cfg: dict) -> str:
    """The OpenAI-SDK base URL for bedrock-openai."""
    return f"https://bedrock-runtime.{region(cfg)}.amazonaws.com/openai/v1"


def same_region(a: dict, b: dict) -> bool:
    """bedrock-openai: a Bedrock API key is restored for an unchanged region only."""
    def where(cfg):
        try:
            return region(cfg)
        except BedrockConfigError:
            return None
    wa = where(a)
    return wa is not None and wa == where(b)


def route_url(cfg: dict) -> Optional[str]:
    """The runtime endpoint, for llm_sim.provider_route's reachability check."""
    try:
        return f"https://bedrock-runtime.{region(cfg)}.amazonaws.com"
    except BedrockConfigError:
        return None
