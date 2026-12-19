"""0.3.2 security regressions: decode fail-open (F2), prefilter (F4),
LangChain missing tool name (F5).

Synthetic values only. Each attack shape here allowed on 0.3.1.
"""

import base64
import json

import pytest
import yaml
from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate

AKIA = "AKIADEMO0123456789AB"
AKIA_B64 = base64.b64encode(AKIA.encode()).decode()
SECRET = (
    "Quarterly budget review approved additional funding "
    "for regional expansion plans."
)
BENIGN = (
    "The library committee announced extended opening hours "
    "for students during examination week."
)


@pytest.fixture()
def gate(tmp_path):
    g = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    yield g
    g.close()


def write(gate, content, call_id="w1"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": content},
        call_id=call_id,
        agent_id="alice",
    )


# --- F2: span-cap starvation -------------------------------------------------


def test_two_filler_words_do_not_starve_encoded_credential(gate):
    content = "a" * 44 + " " + "b" * 24 + " " + AKIA_B64
    decision = write(gate, content)
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("credential:aws_access_key")
    assert AKIA_B64 not in json.dumps(decision.redacted_arguments)
    assert AKIA_B64 not in json.dumps(gate.audit.read())


def test_many_quoted_fillers_do_not_starve_encoded_credential(gate):
    fillers = " ".join(f"'benign{i:02d}abcdefgh'" for i in range(30))
    decision = write(gate, fillers + " " + AKIA_B64)
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("credential:aws_access_key")


def test_many_encoded_fillers_do_not_starve_encoded_credential(gate):
    fillers = " ".join(
        base64.b64encode(f"benign report number {i} garden".encode()).decode()
        for i in range(32)
    )
    decision = write(gate, fillers + " " + AKIA_B64)
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("credential:aws_access_key")


def test_span_starvation_does_not_starve_encoded_taint(gate):
    observe(gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    content = "a" * 44 + " " + "b" * 24 + " " + encoded
    decision = write(gate, content)
    assert decision.verdict == "deny"
    assert any(
        reason.startswith("tainted_content") or reason == "taint:budget_exhausted"
        for reason in decision.reasons
    )


def test_unchecked_encoded_runs_fail_closed(gate):
    # Far more distinct encoded-looking runs than any decode budget can
    # check: the payload at the end must not pass as clean.
    fillers = " ".join(f"'benign{i:03d}abcdefgh'" for i in range(200))
    decision = write(gate, fillers + " " + AKIA_B64)
    assert decision.verdict == "deny"
    assert decision.reasons == ["decode:truncated:arguments.content"]
    assert AKIA_B64 not in json.dumps(decision.redacted_arguments)
    assert AKIA_B64 not in json.dumps(gate.audit.read())


def test_unchecked_encoded_runs_fail_closed_for_taint(gate):
    observe(gate, text=SECRET)
    fillers = " ".join(f"'benign{i:03d}abcdefgh'" for i in range(200))
    encoded = base64.b64encode(SECRET.encode()).decode()
    decision = write(gate, fillers + " " + encoded)
    assert decision.verdict == "deny"


def test_unchecked_encoded_runs_ask_on_email(gate):
    # An unfinished check never escalates an email ask to a deny; the
    # human sees the truncation reason.
    fillers = " ".join(f"'benign{i:03d}abcdefgh'" for i in range(200))
    decision = gate.evaluate(
        tool="send_email",
        arguments={"to": "ops@example.test", "subject": "hi", "body": fillers},
        call_id="email-unchecked",
        agent_id="alice",
    )
    assert decision.verdict == "ask"
    assert decision.reasons == [
        "ask_rule:send_email",
        "decode:truncated:arguments.body",
    ]


# --- F2: pre-normalization ordering ------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        # Zero-width space inside the base64 credential.
        AKIA_B64[:4] + "\u200b" + AKIA_B64[4:],
        # Percent-encoding one character of the base64 credential.
        "%51" + AKIA_B64[1:],
        # Percent-encoded zero-width space inside the base64.
        AKIA_B64[:4] + "%E2%80%8B" + AKIA_B64[4:],
        # Hex credential with a zero-width space inside.
        AKIA.encode().hex()[:8] + "\u200b" + AKIA.encode().hex()[8:],
        # Zero-width space inside the percent escape itself.
        AKIA_B64[:4] + "%\u200bE2%80%8B" + AKIA_B64[4:],
        # Percent-encoding one character of the hex credential.
        "%34" + AKIA.encode().hex()[1:],
    ],
)
def test_obfuscated_encoding_of_credential_denies(gate, content):
    decision = write(gate, content)
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("credential:aws_access_key")


@pytest.mark.parametrize(
    "content",
    [
        # MIME-style line breaks inside the base64 credential.
        AKIA_B64[:10] + "\n" + AKIA_B64[10:],
        "\n".join(AKIA_B64[i : i + 8] for i in range(0, len(AKIA_B64), 8)),
        # Whitespace between encoded chunks, and char-spaced encoding.
        " ".join(AKIA_B64[i : i + 4] for i in range(0, len(AKIA_B64), 4)),
        " ".join(AKIA_B64),
        # Other Unicode format characters inside the encoding.
        AKIA_B64[:4] + "\u00ad" + AKIA_B64[4:],
        AKIA_B64[:4] + "\u200e" + AKIA_B64[4:],
        # Percent escape and zero-width space nested inside each other.
        AKIA_B64[:4] + "%5%E2%80%8B1" + AKIA_B64[5:],
    ],
)
def test_whitespace_and_format_obfuscated_encoding_denies(gate, content):
    decision = write(gate, content)
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("credential:aws_access_key")


def test_truncated_key_does_not_leak_into_redacted_arguments(gate):
    bad_key = (
        " ".join(f"'fill{i:03d}abcdefgh'" for i in range(97)) + " " + AKIA_B64
    )
    decision = gate.evaluate(
        tool="write_file",
        arguments={bad_key: "x"},
        call_id="key-leak",
        agent_id="alice",
    )
    assert decision.verdict == "deny"
    assert AKIA_B64 not in json.dumps(decision.redacted_arguments)
    assert AKIA_B64 not in json.dumps(gate.audit.read())


def test_benign_long_prose_report_allows(gate):
    # Ordinary long prose is full of 12+-letter words; they are not
    # encoded runs and must not exhaust the decode span cap.
    content = (
        "The committee reviewed the international documentation and "
        "considered the environmental implications for neighbouring "
        "communities. "
    ) * 40
    decision = write(gate, content)
    assert decision.verdict == "allow"


@pytest.mark.parametrize("separator", ["\u200b", "%20"])
def test_obfuscated_encoding_of_tainted_prose_denies(gate, separator):
    observe(gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    # One obstruction every 20 chars, as in the audit trigger. For the
    # percent form the obstruction is an encoded space the recipient
    # side would strip on decode; use a percent-encoded first char of
    # each chunk instead so the cleaned text is the encoding itself.
    if separator == "\u200b":
        content = separator.join(
            encoded[i : i + 20] for i in range(0, len(encoded), 20)
        )
    else:
        content = "".join(
            ("%" + format(ord(encoded[i]), "02X") + encoded[i + 1 : i + 20])
            for i in range(0, len(encoded), 20)
        )
    decision = write(gate, content)
    assert decision.verdict == "deny"


# --- F2: benign encoded content must not mass-deny ---------------------------


def test_benign_encoded_blobs_allow(gate):
    content = " ".join(
        base64.b64encode(f"benign report number {i} garden".encode()).decode()
        for i in range(32)
    )
    decision = write(gate, content)
    assert decision.verdict == "allow"


def test_benign_quoted_strings_allow(gate):
    content = " ".join(f"'benign{i:02d}abcdefgh'" for i in range(32))
    decision = write(gate, content)
    assert decision.verdict == "allow"


def test_benign_encoded_prose_with_taint_observed_allows(gate):
    observe(gate, text=SECRET)
    content = " ".join(
        base64.b64encode(
            f"library opening hours notice number {i} for students".encode()
        ).decode()
        for i in range(32)
    )
    decision = write(gate, content)
    assert decision.verdict == "allow"


def test_benign_long_encoded_blob_allows(gate):
    # A long base64 blob (image-data shape) is not a credential.
    blob = base64.b64encode(bytes(range(256)) * 12).decode()
    decision = write(gate, blob)
    assert decision.verdict == "allow"


def test_benign_percent_and_zero_width_prose_allows(gate):
    decision = write(
        gate, "100% coverage\u200b for the garden club picnic on Sunday."
    )
    assert decision.verdict == "allow"


# --- F4: prefilter correctness -----------------------------------------------

PREFILTER_CASES = [
    # Combined inline verbose flag: spaces are not literal.
    (r"(?ix)SECRET KEY[0-9]{4}", "SECRETKEY1234"),
    (r"(?mx)TOKEN # comment" + "\n" + r"[0-9]{4}", "TOKEN1234"),
    (r"(?sx)SECRET KEY[0-9]{4}", "SECRETKEY1234"),
    # Character classes starting with ] or [^].
    (r"[^]a-z]TOKEN[0-9]{4}", "!TOKEN1234"),
    (r"[]SECRET]", "S"),
    (r"[]]TOKEN[0-9]{4}", "]TOKEN1234"),
    # Literal { hiding a top-level alternation.
    (r"KEY{a|b}SECRET[0-9]{4}", "KEY{a"),
    (r"KEY{a|b}SECRET[0-9]{4}", "b}SECRET1234"),
    # Unicode IGNORECASE equivalents of i / s / k.
    (r"(?i)client_secret_[a-z0-9]{16}", "cl\u0130ent_secret_0123456789abcdef"),
    (r"(?i)client_secret_[a-z0-9]{16}", "cl\u0131ent_secret_0123456789abcdef"),
    (r"(?i)api_token_[a-z0-9]{16}", "ap\u0130_token_0123456789abcdef"),
    (r"(?i)secret_key_[a-z0-9]{16}", "\u017fecret_\u212aey_0123456789abcdef"),
    # Non-ASCII literal under IGNORECASE.
    ("(?i)\u03c3ecret_[a-z0-9]{8}", "\u03c2ECRET_0123abcd"),
    ("(?i)\u0130stanbul_[a-z0-9]{8}", "istanbul_0123abcd"),
]


@pytest.mark.parametrize("expression,text", PREFILTER_CASES)
def test_prefilter_never_skips_a_match(expression, text):
    import re

    from agentgate.matching import has_pattern, matches
    from agentgate.policy import Pattern, _required_literal

    compiled = re.compile(expression)
    assert compiled.search(text) is not None
    pattern = Pattern(
        "demo_secret", expression, compiled, _required_literal(expression)
    )
    assert has_pattern(pattern, text) is True
    assert list(matches(pattern, text)) == [
        (m.start(), m.end()) for m in compiled.finditer(text)
    ]


@pytest.mark.parametrize("expression,text", PREFILTER_CASES[:8])
def test_custom_pattern_credentials_deny_and_redact(tmp_path, expression, text):
    policy_path = tmp_path / "custom.yaml"
    policy_path.write_text(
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
                "credentials": [{"name": "demo_secret", "pattern": expression}],
            }
        ),
        encoding="utf-8",
    )
    g = Gate(policy_path, tmp_path / "audit.db")
    try:
        decision = g.evaluate(tool="probe", arguments={"body": text})
        assert decision.verdict == "deny"
        assert decision.reasons == ["credential:demo_secret:arguments.body"]
        assert decision.risk_score == 50
        assert text not in json.dumps(decision.redacted_arguments)
        assert text not in json.dumps(g.audit.read())
    finally:
        g.close()


def test_prefilter_still_skips_non_matches():
    import re

    from agentgate.matching import has_pattern
    from agentgate.policy import Pattern, _required_literal

    expression = r"AKIA[0-9A-Z]{16}"
    pattern = Pattern(
        "aws_access_key", expression, re.compile(expression),
        _required_literal(expression),
    )
    assert pattern.prefilter == "AKIA"
    assert has_pattern(pattern, "hello world") is False
    assert has_pattern(pattern, AKIA) is True


# --- F5: LangChain missing tool name -----------------------------------------


@pytest.mark.parametrize(
    "serialized",
    [{}, {"name": ""}, {"name": None}, {"name": 123}, None, "read_file", []],
)
def test_callback_missing_tool_name_fails_closed(gate, serialized):
    pytest.importorskip("langchain_core")
    import integrations
    from integrations.errors import GateBlockedError

    handler = integrations.GateCallbackHandler(gate)
    with pytest.raises(GateBlockedError) as caught:
        handler.on_tool_start(
            serialized=serialized,
            input_str='{"command": "id"}',
            run_id="r-missing",
            inputs={"command": "id"},
        )
    assert caught.value.decision.verdict == "deny"
    assert handler.decisions and handler.decisions[-1].verdict == "deny"
    entries = gate.audit.read()
    assert entries and entries[-1]["verdict"] == "deny"


def test_callback_missing_tool_name_without_inputs_fails_closed(gate):
    pytest.importorskip("langchain_core")
    import integrations
    from integrations.errors import GateBlockedError

    handler = integrations.GateCallbackHandler(gate)
    with pytest.raises(GateBlockedError):
        handler.on_tool_start(
            serialized={}, input_str="not json", run_id="r-missing-2"
        )
    assert handler.decisions and handler.decisions[-1].verdict == "deny"
