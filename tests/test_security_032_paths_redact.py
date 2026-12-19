"""0.3.2 security group C: F7 path keys, F8 split redaction,
F9 selector hashing, F10 cross-chunk write tracking."""

import json
import sqlite3

from conftest import DEFAULT_POLICY
from test_phase3 import observe
from test_phase5_k7 import CHUNK1, CHUNK2, SECRET, write

from agentgate import Gate, Policy
from agentgate.redact import redact
from agentgate.taint import restricted_path

PREFIXES = ("/home/agent/private/",)
LONG_TEXT = (
    "The quarterly review covers the acquisition in detail: the board "
    "approved the purchase in the spring, the integration team finished "
    "the migration in the summer, and the combined unit now reports a "
    "single set of numbers to the market each quarter."
)


def _add_tools(policy):
    policy.setdefault("flow", {})["read_tools"] = [
        "search_emails",
        "get_webpage",
        "read_channel",
    ]
    policy["flow"]["write_tools"] = ["post_webpage", "send_message"]
    policy["tools"]["read_file"]["args_schema"]["properties"]["file_path"] = {
        "type": "string"
    }
    policy["tools"]["read_file"]["args_schema"]["required"] = []
    policy["tools"]["search_emails"] = {
        "action": "allow",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    }
    policy["tools"]["get_webpage"] = {
        "action": "allow",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
            "additionalProperties": False,
        },
    }
    policy["tools"]["read_channel"] = {
        "action": "allow",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {"channel": {"type": "string"}},
            "required": ["channel"],
            "additionalProperties": False,
        },
    }
    policy["tools"]["post_webpage"] = {
        "action": "allow",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["url", "content"],
            "additionalProperties": False,
        },
    }
    policy["tools"]["send_message"] = {
        "action": "allow",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "message": {"type": ["string", "array"]},
                "options": {"type": "object"},
            },
            "required": ["recipient", "message"],
            "additionalProperties": False,
        },
    }


# --- F7 -----------------------------------------------------------------


def test_restricted_path_resolves_dotdot_and_fails_closed_on_nul():
    assert restricted_path(
        "/home/agent/public/../private/secrets.txt", PREFIXES
    )
    assert restricted_path("/home/agent/private/./secrets.txt", PREFIXES)
    assert not restricted_path(
        "/home/agent/private/../public/notes.txt", PREFIXES
    )
    assert restricted_path("/tmp/notes.txt\x00", PREFIXES)
    assert not restricted_path("/tmp/notes.txt\x00", ())
    assert restricted_path("public/../private/secrets.txt", ("private/",))


def test_file_path_traversal_denies(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_tools), tmp_path / "audit.db")
    result = gate.evaluate(
        tool="read_file",
        arguments={"file_path": "/home/agent/public/../private/secrets.txt"},
        agent_id="alice",
    )
    assert result.verdict == "deny"
    assert result.reasons == ["path:traversal"]
    gate.close()


def test_destination_and_nested_path_traversal_and_nul_deny(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_tools), tmp_path / "audit.db")
    dest = gate.evaluate(
        tool="upload_file",
        arguments={"destination": "/allowed/../../etc/passwd", "content": "x"},
        agent_id="alice",
    )
    assert dest.verdict == "deny"
    assert dest.reasons == ["path:traversal"]
    nested = gate.evaluate(
        tool="send_message",
        arguments={
            "recipient": "bob",
            "message": "hello",
            "options": {"file_path": "/tmp/../etc/passwd"},
        },
        agent_id="alice",
    )
    assert nested.verdict == "deny"
    assert nested.reasons == ["path:traversal"]
    nul = gate.evaluate(
        tool="read_file",
        arguments={"file_path": "/tmp/notes.txt\x00.png"},
        agent_id="alice",
    )
    assert nul.verdict == "deny"
    assert nul.reasons == ["path:invalid"]
    encoded = gate.evaluate(
        tool="read_file",
        arguments={"file_path": "/home/agent/public/%2e%2e/private/secrets.txt"},
        agent_id="alice",
    )
    assert encoded.verdict == "deny"
    assert encoded.reasons == ["path:traversal"]
    gate.close()


def test_benign_path_like_values_and_content_dots_allow(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_tools), tmp_path / "audit.db")
    read = gate.evaluate(
        tool="read_file",
        arguments={"file_path": "/home/agent/private/source.txt"},
        agent_id="alice",
    )
    assert read.verdict == "allow"
    # Traversal spelling inside payload content is prose, not a path.
    result = write(gate, "See ../notes and ..\\draft for the summary.")
    assert result.verdict == "allow"
    gate.close()


# --- F8 -----------------------------------------------------------------


def test_split_credential_redacted_with_sibling_containers():
    policy = Policy.load(DEFAULT_POLICY)
    cases = [
        {"a": "QUtJQURFTU8wMT", "b": "IzNDU2Nzg5QUI=", "meta": {}},
        {"a": "akiademoab", "b": "cdefghijkl", "c": []},
        {"items": ["akiademoab", "cdefghijkl"]},
        {"x": {"p1": "akiademoab"}, "y": {"p2": "cdefghijkl"}},
        ["akiademoab", "cdefghijkl"],
    ]
    for case in cases:
        encoded = json.dumps(redact(case, policy))
        for fragment in (
            "QUtJQURFTU8wMT",
            "IzNDU2Nzg5QUI=",
            "akiademoab",
            "cdefghijkl",
        ):
            assert fragment not in encoded, case


def test_split_numeric_phone_redacted_with_sibling_container():
    policy = Policy.load(DEFAULT_POLICY)
    result = redact({"a": 6012345, "b": 6789, "meta": {}}, policy)
    assert "6012345" not in json.dumps(result)
    assert "6789" not in json.dumps(result)


def test_split_redaction_preserves_innocent_siblings():
    policy = Policy.load(DEFAULT_POLICY)
    result = redact(
        {
            "recipients": ["bob@example.com"],
            "subject": "Hello team",
            "body": "Meeting notes for Tuesday.",
        },
        policy,
    )
    assert result["recipients"] == ["[REDACTED:email]"]
    assert result["subject"] == "Hello team"
    assert result["body"] == "Meeting notes for Tuesday."


def test_split_redaction_still_masks_beside_a_full_credential():
    policy = Policy.load(DEFAULT_POLICY)
    result = redact(
        {
            "full": "AKIADEMO0123456789AB",
            "a": "akiademoab",
            "b": "cdefghijkl",
            "meta": {},
        },
        policy,
    )
    encoded = json.dumps(result)
    assert "akiademoab" not in encoded
    assert "cdefghijkl" not in encoded
    assert "AKIADEMO0123456789AB" not in encoded


# --- F9 -----------------------------------------------------------------


def _selectors(db_path):
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT selectors FROM taint_observations"
        ).fetchall()
    return [row[0] for row in rows]


def test_read_selectors_stored_as_hashes_only(tmp_path, policy_factory):
    db = tmp_path / "audit.db"
    gate = Gate(policy_factory(_add_tools), db)
    read = gate.evaluate(
        tool="search_emails",
        arguments={"query": "alice@corp.com"},
        agent_id="alice",
    )
    assert read.verdict == "allow"
    gate.observe(read.call_id, LONG_TEXT)
    page = gate.evaluate(
        tool="get_webpage",
        arguments={"url": "https://api.example/doc?token=sekritvalue123"},
        agent_id="alice",
    )
    assert page.verdict == "allow"
    gate.observe(page.call_id, LONG_TEXT)
    gate.close()
    stored = " ".join(_selectors(db))
    assert "alice@corp.com" not in stored
    assert "alice" not in stored
    assert "sekritvalue123" not in stored
    assert "api.example" not in stored


def test_user_named_provenance_survives_selector_hashing_and_reopen(
    tmp_path, policy_factory
):
    db = tmp_path / "audit.db"
    policy = policy_factory(_add_tools)
    task = "Forward the latest message from the general channel to the team."
    gate = Gate(policy, db, user_task=task)
    read = gate.evaluate(
        tool="read_channel",
        arguments={"channel": "general"},
        agent_id="alice",
    )
    assert read.verdict == "allow"
    gate.observe(read.call_id, LONG_TEXT)
    assert write(gate, LONG_TEXT).verdict == "allow"
    gate.close()
    reopened = Gate(policy, db, user_task=task)
    assert write(reopened, LONG_TEXT).verdict == "allow"
    reopened.close()
    # The same observation under an unnamed task still denies.
    other = Gate(
        policy, db, user_task="Forward the latest message to the team."
    )
    assert write(other, LONG_TEXT).verdict == "deny"
    other.close()


def test_legacy_raw_selectors_scrubbed_on_open(tmp_path, policy_factory):
    db = tmp_path / "audit.db"
    policy = policy_factory(_add_tools)
    gate = Gate(policy, db)
    gate._taint.observe(
        "alice", "call-1", "search_emails", LONG_TEXT,
        selectors=("alice@corp.com",),
    )
    # Simulate a pre-fix row written with a raw selector.
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE taint_observations SET selectors=?",
            (json.dumps(["alice@corp.com"]),),
        )
    gate.close()
    reopened = Gate(policy, db)
    reopened.close()
    assert "alice@corp.com" not in " ".join(_selectors(db))


# --- F10 ----------------------------------------------------------------


def test_declared_write_tool_chunks_join_across_calls(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_tools), tmp_path / "audit.db")
    observe(gate, text=SECRET)
    first = gate.evaluate(
        tool="post_webpage",
        arguments={"url": "https://x.test", "content": CHUNK1},
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="post_webpage",
        arguments={"url": "https://x.test", "content": CHUNK2},
        agent_id="alice",
    )
    assert second.verdict == "deny"
    assert second.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_nonstandard_payload_key_split_and_chunks_deny(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_tools), tmp_path / "audit.db")
    observe(gate, text=SECRET)
    intra = gate.evaluate(
        tool="send_message",
        arguments={"recipient": "bob", "message": [CHUNK1, CHUNK2]},
        agent_id="alice",
    )
    assert intra.verdict == "deny"
    assert intra.reasons == ["tainted_content:arguments.message"]
    gate.close()

    gate = Gate(policy_factory(_add_tools), tmp_path / "audit2.db")
    observe(gate, text=SECRET)
    first = gate.evaluate(
        tool="send_message",
        arguments={"recipient": "bob", "message": CHUNK1},
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="send_message",
        arguments={"recipient": "bob", "message": CHUNK2},
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


def test_approved_ask_write_feeds_cross_chunk_buffer(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    asked = gate.evaluate(
        tool="send_email",
        arguments={
            "to": "review@outside.example",
            "subject": "Notes",
            "body": CHUNK1,
        },
        agent_id="alice",
    )
    assert asked.verdict == "ask"
    assert gate.resolve(asked.call_id, approved=True, approver="human") == "allow"
    assert write(gate, CHUNK2).verdict == "deny"
    gate.close()


def test_rejected_ask_write_does_not_feed_buffer(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    asked = gate.evaluate(
        tool="send_email",
        arguments={
            "to": "review@outside.example",
            "subject": "Notes",
            "body": CHUNK1,
        },
        agent_id="alice",
    )
    assert asked.verdict == "ask"
    assert gate.resolve(asked.call_id, approved=False, approver="human") == "deny"
    assert write(gate, CHUNK2).verdict == "allow"
    gate.close()
