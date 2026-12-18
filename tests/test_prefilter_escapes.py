"""Valid regex escapes must not hide credentials from the fast prefilter."""

import json

import pytest
import yaml

EXPRESSIONS = [
    r"\x41LERT[0-9]{4}",
    r"\u0041LERT[0-9]{4}",
    r"\U00000041LERT[0-9]{4}",
    r"\101LERT[0-9]{4}",
    r"\N{LATIN CAPITAL LETTER A}LERT[0-9]{4}",
]


@pytest.fixture(params=EXPRESSIONS)
def escaped_policy_path(tmp_path, request):
    path = tmp_path / "escaped.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "tools": {
                    "probe": {
                        "action": "allow",
                        "args_schema": {
                            "type": "object",
                            "properties": {"body": {"type": "string"}},
                            "required": ["body"],
                            "additionalProperties": False,
                        },
                    }
                },
                "credentials": [
                    {"name": "demo_secret", "pattern": request.param}
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("padding", ["", "x" * 1100 + " "])
def test_escaped_patterns_match_in_both_matching_apis(escaped_policy_path, padding):
    from agentgate import Policy
    from agentgate.matching import has_pattern, matches

    pattern = Policy.load(escaped_policy_path).credentials[0]
    text = padding + "ALERT1234"
    expected_spans = [(m.start(), m.end()) for m in pattern.compiled.finditer(text)]
    assert expected_spans
    assert has_pattern(pattern, text) is True
    assert list(matches(pattern, text)) == expected_spans
    assert has_pattern(pattern, padding + "ALERTabcd") is False


def test_escaped_credentials_deny_score_and_redact(escaped_policy_path, tmp_path):
    from agentgate import Gate

    gate = Gate(escaped_policy_path, tmp_path / "audit.db")
    try:
        decision = gate.evaluate(tool="probe", arguments={"body": "ALERT1234"})
        assert decision.verdict == "deny"
        assert decision.reasons == ["credential:demo_secret:arguments.body"]
        assert decision.risk_score == 50
        assert decision.redacted_arguments == {"body": "[REDACTED:demo_secret]"}
        assert "ALERT1234" not in json.dumps(gate.audit.read())
        assert decision.checked_arguments == {"body": "ALERT1234"}
        benign = gate.evaluate(tool="probe", arguments={"body": "ALERTabcd"})
        assert benign.verdict == "allow"
        assert benign.risk_score == 0
        assert benign.redacted_arguments == {"body": "ALERTabcd"}
    finally:
        gate.close()


def test_literal_backslash_before_escape_like_text_still_matches():
    import re

    from agentgate.matching import has_pattern
    from agentgate.policy import Pattern, _required_literal

    expression = r"\\x41LERT[0-9]{4}"
    pattern = Pattern(
        "literal_backslash",
        expression,
        re.compile(expression),
        _required_literal(expression),
    )
    assert has_pattern(pattern, r"\x41LERT1234") is True
    assert has_pattern(pattern, "ALERT1234") is False
