"""Exercise the native tool loop, score guard, and fallback without a hosted key."""

import json
import os
from io import BytesIO
from urllib.error import HTTPError
from unittest.mock import patch

import httpx
from groq import APIStatusError

from agent import ReviewTools, request_json, run_agent


def response(name, arguments, identifier):
    return {"output": [{"type": "function_call", "call_id": identifier, "name": name,
                        "arguments": json.dumps(arguments)}]}


def groq_response(name, arguments, identifier):
    return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
        {"id": identifier, "type": "function",
         "function": {"name": name, "arguments": json.dumps(arguments)}}],
    }}]}


def main():
    error = HTTPError("https://api.openai.com/v1/responses", 429, "Too Many Requests", {},
                      BytesIO(b'{"error":{"code":"credit_balance_exhausted"}}'))
    with patch("agent.urlopen", side_effect=error):
        try:
            request_json("https://api.openai.com/v1/responses", {}, {}, 1)
        except RuntimeError as exc:
            assert "credit_balance_exhausted" in str(exc)
        else:
            raise AssertionError("Expected the provider error.")
    error = APIStatusError("Forbidden", response=httpx.Response(403, request=httpx.Request(
        "POST", "https://api.groq.com/openai/v1/chat/completions")),
        body={"error": {"code": "model_permission_blocked_org"}})
    with patch("groq.Groq") as client:
        client.return_value.__enter__.return_value.chat.completions.create.side_effect = error
        try:
            request_json("https://api.groq.com/openai/v1/chat/completions", {},
                         {"Authorization": "Bearer test"}, 1)
        except RuntimeError as exc:
            assert "model_permission_blocked_org" in str(exc)
        else:
            raise AssertionError("Expected the provider error.")
    inventory = {"package": "test.app", "permissions": [
        {"permission": "android.permission.READ_CONTACTS"},
        {"permission": "android.permission.RECORD_AUDIO"},
    ]}
    usage = {"status": "Not detected", "used": False, "evidence": []}
    policy = {"risk_levels": {"high": 55}}
    scores = {"score": 80.5, "flags": [
        {"permission": "read_contacts", "label": "Read contacts", "points": 80.5, "reason": "Contacts mismatch."},
        {"permission": "microphone", "label": "Microphone", "points": 45.5, "reason": "Microphone mismatch."},
    ], "unsupported_permissions": []}
    with (patch("agent.ReviewTools.read_apk", return_value=b"test"),
          patch("agent.inspect_apk", return_value=inventory),
          patch("agent.load_scorer", return_value=(None, policy)),
          patch("agent.predict_description", return_value={}),
          patch("agent.core_score_permissions", return_value=scores),
          patch("agent.core_check_code_usage", return_value=usage) as code):
        tools = ReviewTools("test.apk", "Weather")
        assert "error" in tools.call("check_code_usage", {"permission": "microphone"}, "agent")
        tools.get_permissions()
        tools.score_permissions()
        assert "error" in tools.call("check_code_usage", {"permission": "microphone"}, "agent")
        code.assert_not_called()
        responses = [
            response("get_permissions", {}, "1"),
            response("score_permissions", {}, "2"),
            response("check_code_usage", {"permission": "read_contacts"}, "3"),
            {"output": [{"type": "message", "content": [{"type": "output_text",
                         "text": '{"permission_order":["read_contacts","microphone"]}'}]}]},
        ]
        with (patch.dict(os.environ, {"GROQ_API_KEY": "", "OPENAI_API_KEY": "test", "ANTHROPIC_API_KEY": ""}),
              patch("agent.request_json", side_effect=responses) as api):
            result = run_agent("test.apk", "Weather")
            assert result["mode"] == "agent" and len(result["log"]) == 3
            assert [row["score"] for row in result["report"]["flags"]] == [80.5, 45.5]
            assert result["report"]["flags"][1]["used_in_code"].startswith("Not checked")
            assert api.call_args.args[1]["input"][-2]["type"] == "function_call_output"
        code.assert_called_once_with(tools.path, "READ_CONTACTS")
        with (patch.dict(os.environ, {"GROQ_API_KEY": "", "OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": "test"}),
              patch("agent.request_json", side_effect=RuntimeError("API unavailable"))):
            result = run_agent("test.apk", "Weather")
            assert result["mode"] == "fallback"
            assert [entry["tool"] for entry in result["log"]] == ["get_permissions", "score_permissions", "check_code_usage"]
            assert result["report"]["mismatch_score"] == 80.5
        anthropic_responses = [
            {"content": [{"type": "tool_use", "id": "a", "name": "get_permissions", "input": {}}]},
            {"content": [{"type": "tool_use", "id": "b", "name": "score_permissions", "input": {}}]},
            {"content": [{"type": "tool_use", "id": "c", "name": "check_code_usage",
                          "input": {"permission": "read_contacts"}}]},
            {"content": [{"type": "text", "text": '{"permission_order":["microphone","read_contacts"]}'}]},
        ]
        with (patch.dict(os.environ, {"GROQ_API_KEY": "", "OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": "test"}),
              patch("agent.request_json", side_effect=anthropic_responses) as api):
            result = run_agent("test.apk", "Weather")
            assert result["provider"] == "Anthropic"
            assert result["report"]["flags"][0]["score"] == 45.5
            assert api.call_args.args[1]["messages"][-2]["content"][0]["type"] == "tool_result"
        with (patch.dict(os.environ, {"GROQ_API_KEY": "", "OPENAI_API_KEY": "test", "ANTHROPIC_API_KEY": ""}),
              patch("agent.request_json", side_effect=[
                  response("get_permissions", {}, str(step)) for step in range(8)
              ])):
            result = run_agent("test.apk", "Weather")
            assert result["mode"] == "fallback"
            assert sum(entry["phase"] == "agent" for entry in result["log"]) == 8
            assert result["report"]["mismatch_score"] == 80.5
        groq_responses = [
            groq_response("get_permissions", {}, "g1"),
            groq_response("score_permissions", {}, "g2"),
            groq_response("check_code_usage", {"permission": "read_contacts"}, "g3"),
            {"choices": [{"message": {"role": "assistant",
                         "content": '{"permission_order":["read_contacts","microphone"]}'}}]},
        ]
        with (patch.dict(os.environ, {"GROQ_API_KEY": "test", "OPENAI_API_KEY": "test"}),
              patch("agent.request_json", side_effect=groq_responses) as api):
            result = run_agent("test.apk", "Weather")
            assert result["provider"] == "Groq"
            assert len(result["log"]) == 3 and result["report"]["flags"][0]["score"] == 80.5
            assert api.call_args.args[0] == "https://api.groq.com/openai/v1/chat/completions"
            tool_message = api.call_args.args[1]["messages"][-2]
            assert tool_message["role"] == "tool" and tool_message["tool_call_id"] == "g3"
    print("Agent native tool-call formats, high-score guard, exact scores and API fallback passed.")


if __name__ == "__main__":
    main()
