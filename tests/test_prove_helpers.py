"""Unit tests for pure helpers in the vulnerability proof script."""

from __future__ import annotations

import json
from pathlib import Path

from prove_vulns import parse_json, summarize_response, write_markdown


def test_parse_json_object() -> None:
    assert parse_json('{"ok": true, "n": 1}') == {"ok": True, "n": 1}


def test_parse_json_non_object_wrapped() -> None:
    assert parse_json("[1, 2]") == {"_value": [1, 2]}
    assert parse_json('"hi"') == {"_value": "hi"}


def test_parse_json_invalid() -> None:
    assert parse_json("not-json") is None
    assert parse_json("") is None


def test_summarize_response_truncates_body() -> None:
    body = "x" * 500
    summary = summarize_response(
        {"status": 200, "ok": True, "json": {"a": 1}, "body": body}
    )
    assert summary["status"] == 200
    assert summary["ok"] is True
    assert summary["json"] == {"a": 1}
    assert summary["body_head"] == "x" * 300


def test_write_markdown_marks_pass_and_fail(tmp_path: Path) -> None:
    out = tmp_path / "results" / "out.md"
    tests = [
        {
            "id": "T1",
            "title": "example pass",
            "required": True,
            "passed": True,
            "expected": "blocked",
            "evidence": "status=401",
            "response": {"status": 401},
        },
        {
            "id": "T2",
            "title": "example fail",
            "required": False,
            "passed": False,
            "expected": "blocked",
            "evidence": "status=200",
            "response": {"status": 200},
        },
    ]
    write_markdown(str(out), "http://localhost:9705", tests)
    text = out.read_text(encoding="utf-8")
    assert "# Huntarr Vulnerability Repro Results" in text
    assert "http://localhost:9705" in text
    assert "| T1 - example pass | Required | **PASS** |" in text
    assert "| T2 - example fail | Optional | **FAIL** |" in text
    assert '"status": 401' in text
    # Ensure response JSON blocks are valid-looking dumps
    assert json.dumps({"status": 401}, indent=2) in text
