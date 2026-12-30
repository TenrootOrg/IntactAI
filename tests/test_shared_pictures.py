# Synthetic evidence only. Both CLI transports are stubbed before launch.
import contextlib
import base64
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "modules/backend"))
import _optional_deps
from services.agentic import claude_cli, subscription_cli as sub
from services.fusion import image_review, evidence_image, case_files, llm_sim, store
from test_evidence_many_events import graph


class ChatPictures(unittest.TestCase):
    def test_only_primary_rows(self):
        f = graph().findings[0]
        details = {"sources": [{"module": "agentic", "flow": "F.1"}]}
        row = {"run_id": "run1", "row_index": 0, "artifact": "Windows.EventLogs.Hayabusa",
               "row": {"Computer": "WS-12", "Password": "do not include"}}
        for mismatch in [dict(row, row_index=1), dict(row, run_id="different"), dict(row, row={})]:
            self.assertIsNone(evidence_image.source_record(f, details, [mismatch]))
        record = evidence_image.source_record(f, details, [row])
        self.assertEqual(record["fields"], [("Computer", "WS-12")])
        self.assertEqual(record["flow"], "F.1")

    def test_no_raw_images_from_masked_cases(self):
        with mock.patch.object(llm_sim, "_agentic_cfg", return_value={"online_llm":{"provider":"codex-subscription"}}), \
                mock.patch.object(llm_sim, "_ai_enabled", return_value=True):
            self.assertEqual(image_review.provider({}), "")
            self.assertEqual(image_review.provider({"masking":{"enabled":True}}), "")
            self.assertEqual(image_review.provider({"masking":{"enabled":False}}), "codex-subscription")

    def test_review_failure_leaves_evidence_alone(self):
        results = {"summary": "Saved."}
        with mock.patch.object(store, "get_case", return_value={}), mock.patch.object(case_files, "update") as update, \
                mock.patch.object(llm_sim, "_real_llm") as call:
            image_review.describe("c", [{"file_id":"one"}], "note", "claude-subscription", results)
            call.assert_not_called()
            update.assert_not_called()
            self.assertEqual(results["image_review"], "unavailable")

    def test_claude_image_block(self):
        token = sub.IMAGE_INPUT.set(("claude-subscription", b"example"))
        self.addCleanup(sub.IMAGE_INPUT.reset, token)
        with mock.patch.object(claude_cli, "is_installed", return_value=True), \
                mock.patch.object(claude_cli, "_run", return_value=SimpleNamespace(
                    stdout='{"type":"system"}\n{"type":"assistant","message":{}}\n{"type":"result","result":"hello"}\n',
                    returncode=0)) as run:
            self.assertEqual(sub.run_prompt("claude-subscription", "describe")["text"], "hello")
            args = run.call_args.args[0]
            self.assertEqual(args[args.index("--output-format")+1], "stream-json")      # the CLI refuses any other pair
            self.assertIn("--no-session-persistence", args)
            self.assertEqual(args[args.index("--tools")+1], "")
            data = json.loads(run.call_args.kwargs["stdin_data"])["message"]["content"]
            self.assertEqual(base64.b64decode(data[0]["source"]["data"]), b"example")
            self.assertEqual(data[1]["text"], "describe")
            with self.assertRaises(sub.SubscriptionCLIError):
                sub.run_prompt("codex-subscription", "describe")

    def test_codex_image_is_temporary(self):
        token = sub.IMAGE_INPUT.set(("codex-subscription", b"example"))
        self.addCleanup(sub.IMAGE_INPUT.reset, token)
        seen = []
        def run(provider, args, home, timeout, stdin_data):
            filename = Path(args[args.index("--image")+1])
            self.assertEqual(filename.read_bytes(), b"example")
            seen.append(filename)
            self.assertIn("read-only", args)
            self.assertIn("--ephemeral", args)
            Path(home,"last_message.txt").write_text("hello")
            return SimpleNamespace(stdout="",stderr="",returncode=0)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sub, "_materialize_home", return_value=tmp), \
                mock.patch.object(sub, "_release_home"), mock.patch.object(sub, "is_installed", return_value=True), \
                mock.patch.object(sub, "has_credentials", return_value=True), \
                mock.patch.object(sub, "_spent_login", return_value=False), mock.patch.object(sub, "_run", run):
            self.assertEqual(sub.run_prompt("codex-subscription", "describe")["text"], "hello")
        self.assertFalse(seen[0].exists())

    def test_png_and_review(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("uses the backend image's Pillow and DejaVu fonts")
        r = dict(host="WS-12", time="12:00", flow="F.1", client="C.1", run="run1",
                 artifact="Windows.EventLogs", row=0, id="f0", title="Example", fields=[("Computer","WS-12")])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"original"
            p.write_bytes(evidence_image.render_png(r).read())
            with Image.open(p) as im:
                self.assertEqual(im.width,1280)
            def inspect(*args,**kwargs):
                name, data = sub.IMAGE_INPUT.get()
                self.assertEqual(name,"codex-subscription")
                self.assertTrue(data.startswith(b"\x89PNG"))
                return "The visible host is WS-12."
            res={"summary":"Saved."}
            with mock.patch.object(store,"get_case",return_value={}), \
                    mock.patch.object(image_review,"provider",return_value="codex-subscription"), \
                    mock.patch.object(case_files,"path_of",return_value=str(p)), \
                    mock.patch.object(case_files,"update",return_value={}) as update, \
                    mock.patch.object(llm_sim,"_real_llm",side_effect=inspect):
                image_review.describe("c",[{"file_id":"p"}],"analyst notes","codex-subscription",res)
                self.assertEqual(res["image_review"],"complete")
                desc=update.call_args.args[2]["description"]
                self.assertIn("analyst notes",desc)
                self.assertIn("WS-12",desc)
                self.assertIsNone(sub.IMAGE_INPUT.get())


if __name__ == "__main__":
    unittest.main()


class ApiProviders(unittest.TestCase):
    """Image review through any configured model, not only the subscriptions (2026-12-21)."""

    def test_any_configured_provider_when_masking_is_off(self):
        for cfg, want in (({"online_llm": {"provider": "openrouter"}}, "openrouter"),
                          ({"llm_mode": "offline", "offline_llm": {"provider": "ollama"}}, "ollama"),
                          ({"online_llm": {"provider": "claude"}, "fusion_llm_mode": "simulated"}, "")):
            with mock.patch.object(llm_sim, "_agentic_cfg", return_value=cfg), \
                    mock.patch.object(llm_sim, "_ai_enabled", return_value=True):
                self.assertEqual(image_review.provider({"masking": {"enabled": False}}), want, cfg)
                self.assertEqual(image_review.provider({"masking": {"enabled": True}}), "")   # never masked away

    def test_each_api_shape_carries_the_picture_once(self):
        from services.agentic.analyzers import _llm
        sent = {}

        class Comp:
            def create(self, **kw):
                sent["openai"] = kw["messages"][-1]["content"]
                return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content="a screen", reasoning=None), finish_reason="stop")],
                                             usage=None, model="m")

        class Client:
            def __init__(self, **kw):
                self.chat = types.SimpleNamespace(completions=Comp())
        token = _llm.IMAGE_INPUT.set(b"PNGDATA")
        try:
            with mock.patch.dict(sys.modules, {"openai": types.SimpleNamespace(OpenAI=Client)}), \
                    mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None):
                try:
                    _llm._call_openai_compatible("openrouter", "describe", "sys", "k", "m", 100)
                except Exception:                    # the reply parsing is not under test here
                    pass
            parts = sent["openai"]
            self.assertEqual(parts[0], {"type": "text", "text": "describe"})
            self.assertTrue(parts[1]["image_url"]["url"].startswith("data:image/png;base64,"))

            class Msgs:
                def stream(self, **kw):
                    sent["anthropic"] = kw["messages"][0]["content"]
                    reply = types.SimpleNamespace(content=[types.SimpleNamespace(type="text", text="ok")], stop_reason="end_turn")
                    return contextlib.nullcontext(types.SimpleNamespace(get_final_message=lambda: reply))
            with mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None):
                _llm._anthropic_messages("Claude", "claude", types.SimpleNamespace(messages=Msgs()), "m", "describe", "sys", 100, None)
            self.assertEqual(sent["anthropic"][0]["type"], "image")
            self.assertEqual(sent["anthropic"][1], {"type": "text", "text": "describe"})

            class Resp:
                def raise_for_status(self):
                    pass

                def json(self):
                    return {"response": "ok"}
            with mock.patch.object(_llm.requests, "post", lambda url, json, timeout, headers: sent.setdefault("ollama", json) and Resp()), \
                    mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None):
                _llm._call_llm_offline("describe", "sys", {"provider": "ollama", "model": "llava"}, 4096, 30)
            self.assertEqual(len(sent["ollama"]["images"]), 1)
        finally:
            _llm.IMAGE_INPUT.reset(token)
        # no picture: plain text, as before
        sent.clear()
        with mock.patch.dict(sys.modules, {"openai": types.SimpleNamespace(OpenAI=Client)}), \
                mock.patch.object(_llm, "_record_llm_usage", lambda *a, **k: None):
            try:
                _llm._call_openai_compatible("openrouter", "describe", "sys", "k", "m", 100)
            except Exception:
                pass
        self.assertEqual(sent["openai"], "describe")

    def test_a_model_that_cannot_see_images_is_not_an_observation(self):
        result = {"summary": ""}
        with mock.patch.object(image_review, "provider", return_value="openrouter"), \
                mock.patch.object(image_review, "_pixels", return_value=b"PNG"), \
                mock.patch("services.fusion.case_files.path_of", return_value="/x"), \
                mock.patch("services.fusion.store.get_case", return_value={}), \
                mock.patch.object(llm_sim, "_real_llm", return_value="I'm sorry, I cannot see any image attached."):
            image_review.describe("c1", [{"file_id": "f1"}], "what is this", "openrouter", result)
        self.assertEqual(result["image_review"], "unavailable")
        self.assertNotIn("cannot see", result["summary"])
