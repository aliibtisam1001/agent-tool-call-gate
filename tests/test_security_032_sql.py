"""0.3.2 SQL security regressions: NFKC differential (F1) and
non-SQLite lexer / table-extraction differentials (F12/F14).

The gate must check the SQL that will actually execute (the raw
string) as well as its NFKC-normalized reading, and must fail closed
on constructs whose meaning differs between SQL dialects instead of
picking one dialect's interpretation.
"""

import pytest
from conftest import DEFAULT_POLICY

from agentgate import Gate
from agentgate.sql import classify_sql, read_tables

SECRET = "alpha bravo charlie delta echo foxtrot golf hotel"


# --- F1: NFKC normalization differential -----------------------------------
# Fullwidth characters normalize (NFKC) to SQL syntax (--, /*, '), so a
# checker that only reads the normalized form sees a comment/literal
# where SQLite sees a plain alias and executes the rest of the query.


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 AS \uff0d\uff0d, * FROM secrets",
        "SELECT 1 AS \uff07, * FROM secrets -- \uff07",
        "SELECT 1 AS \uff0f\uff0a, * FROM secrets",
    ],
)
def test_f1_restricted_table_is_seen_despite_fullwidth_alias(sql):
    tables = read_tables(sql)
    assert tables is None or "secrets" in tables


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 AS \uff0d\uff0d; DROP TABLE customers",
        "SELECT 1 AS \uff07; DROP TABLE customers; -- \uff07",
        "SELECT 1 AS \uff0f\uff0a; DROP TABLE customers",
    ],
)
def test_f1_stacked_statement_behind_fullwidth_alias_denies(sql):
    assert classify_sql(sql) is not None


def test_f1_gate_taints_restricted_read_behind_fullwidth_alias(
    tmp_path, policy_factory
):
    gate = Gate(
        policy_factory(lambda p: p.update(flow={"restricted_tables": ["secrets"]})),
        tmp_path / "audit.db",
    )
    # The fullwidth-apostrophe alias is the variant whose normalized
    # reading is still a valid SELECT, so it reaches observe(); the
    # fullwidth-hyphen/slash variants deny outright (their normalized
    # readings are not valid SELECTs), which is also fail-closed.
    denied = gate.evaluate(
        tool="query_db",
        arguments={"sql": "SELECT 1 AS \uff0d\uff0d, * FROM secrets"},
        agent_id="alice",
    )
    assert denied.verdict == "deny"
    read = gate.evaluate(
        tool="query_db",
        arguments={"sql": "SELECT 1 AS \uff07, * FROM secrets -- \uff07"},
        agent_id="alice",
    )
    assert read.verdict == "allow"
    gate.observe(read.call_id, SECRET)
    write = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": SECRET},
        agent_id="alice",
    )
    assert write.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_f1_gate_denies_stacked_behind_fullwidth_alias(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        tool="query_db",
        arguments={"sql": "SELECT 1 AS \uff0d\uff0d; DROP TABLE customers"},
    )
    assert result.verdict == "deny"
    assert result.reasons == ["sql:stacked"]
    gate.close()


def test_f1_fullwidth_keyword_still_denies():
    assert classify_sql("\uff24\uff32\uff2f\uff30 TABLE x") == "sql:not_select"


def test_f1_unicode_literal_and_identifier_still_allow():
    # Ordinary non-ASCII content whose NFKC form changes no token
    # boundary must keep working.
    assert classify_sql("SELECT 'caf\u00e9 \u6771\u4eac' FROM t") is None
    assert read_tables("SELECT 'caf\u00e9' FROM t") == {"t"}
    assert classify_sql("SELECT caf\u00e9 FROM t") is None
    assert read_tables("SELECT caf\u00e9 FROM t") == {"t"}


# --- F12/F14: non-SQLite lexer differentials --------------------------------
# Each construct below is a comment/literal boundary in one dialect
# and live syntax in another. The lexer must fail closed (deny /
# indeterminate tables) rather than adopt one dialect's reading.


@pytest.mark.parametrize(
    "sql",
    [
        # Backslash-escaped quote (MySQL, Postgres E'...').
        r"SELECT E'\''; DROP TABLE customers; -- '",
        r"SELECT '\'', * FROM secrets -- '",
        # MySQL # line comment.
        "SELECT 1 # '\n; DROP TABLE customers; -- '",
        # Postgres nested block comment.
        "SELECT /* ' /* */ ' */ ; DROP TABLE customers; -- '",
        # Postgres dollar quoting.
        "SELECT $$ ' $$ ; DROP TABLE customers; -- '",
        "SELECT $body$ ' $body$ ; DROP TABLE customers; -- '",
        # MySQL executable comment.
        "SELECT /*! , * FROM secrets */ 1",
        "SELECT /*!50000 , * FROM secrets */ 1",
        # MySQL requires whitespace after -- for a comment.
        "SELECT 1--x; DROP TABLE customers; -- '",
        # Unterminated literal / block comment swallowing the tail.
        "SELECT 'x; DROP TABLE customers",
        "SELECT /* ; DROP TABLE customers",
    ],
)
def test_f12_dialect_differential_denies(sql):
    assert classify_sql(sql) is not None


@pytest.mark.parametrize(
    "sql",
    [
        'SELECT "a\\" , * FROM secrets -- "',  # \" in a MySQL string
        r"SELECT E'\'', * FROM secrets -- '",
        "SELECT 1 # '\n, * FROM secrets -- '",
        "SELECT /* ' /* */ , * FROM secrets -- ' */ 1",
        "SELECT $$ ' $$, * FROM secrets -- '",
    ],
)
def test_f12_dialect_differential_tables_fail_closed(sql):
    tables = read_tables(sql)
    assert tables is None or "secrets" in tables


def test_f12_ordinary_comments_and_literals_still_allow():
    assert classify_sql("SELECT 1 -- a comment\n, 2 FROM t") is None
    assert classify_sql("SELECT /* a comment */ 1 FROM t") is None
    assert classify_sql("SELECT '#tag', 'a$$b', 'C:\\temp' FROM t") is None
    assert read_tables("SELECT '#tag' FROM t") == {"t"}
    # Positional parameter is not dollar quoting.
    assert classify_sql("SELECT $1 FROM t") is None
    assert read_tables("SELECT $1 FROM t") == {"t"}


# --- F12/F14: FROM ONLY / LATERAL and multi-part names ----------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM ONLY secrets",
        "SELECT * FROM LATERAL secrets",
        "SELECT * FROM t JOIN ONLY secrets ON 1=1",
        "SELECT * FROM t, ONLY secrets",
        "SELECT * FROM main.public.secrets",
        "SELECT * FROM a.b.c.secrets",
        'SELECT * FROM main."public"."secrets"',
        "SELECT * FROM [main].[public].[secrets]",
        "SELECT * FROM public.secrets",
    ],
)
def test_f12_table_extraction_sees_restricted_table(sql):
    tables = read_tables(sql)
    assert tables is None or "secrets" in tables


def test_f12_only_parenthesized_fails_closed():
    assert read_tables("SELECT * FROM ONLY (secrets)") is None


def test_f12_plain_table_extraction_unchanged():
    assert read_tables("SELECT * FROM orders o, customers c") == {
        "orders",
        "customers",
    }
    assert read_tables("SELECT * FROM orders JOIN customers ON 1=1") == {
        "orders",
        "customers",
    }
    assert read_tables("SELECT * FROM public.orders") == {"orders"}


def test_f12_gate_taints_only_and_three_part_reads(tmp_path, policy_factory):
    gate = Gate(
        policy_factory(lambda p: p.update(flow={"restricted_tables": ["secrets"]})),
        tmp_path / "audit.db",
    )
    for i, sql in enumerate(
        ("SELECT * FROM ONLY secrets", "SELECT * FROM main.public.secrets")
    ):
        agent = f"a{i}"
        read = gate.evaluate(tool="query_db", arguments={"sql": sql}, agent_id=agent)
        assert read.verdict == "allow"
        gate.observe(read.call_id, SECRET)
        write = gate.evaluate(
            tool="write_file",
            arguments={"path": "/tmp/notes.txt", "content": SECRET},
            agent_id=agent,
        )
        assert write.reasons == ["tainted_content:arguments.content"]
    gate.close()


# --- Edge cases around the fixes --------------------------------------------


def test_edge_benign_constructs_still_allow():
    # Backslash not escaping the closing quote, LIKE escapes, hints,
    # comment markers inside literals, parameters, table functions.
    assert classify_sql(r"SELECT * FROM t WHERE x LIKE 'a\%b'") is None
    assert classify_sql(r"SELECT * FROM t WHERE x='a\\'") is None
    assert classify_sql("SELECT /*+ INDEX(t) */ * FROM t") is None
    assert classify_sql("SELECT 'a$$b', '#x', '/*!x*/' FROM t") is None
    assert read_tables("SELECT * FROM generate_series(1, 10)") == {"generate_series"}
    assert read_tables("SELECT only FROM t") == {"t"}
    assert read_tables('SELECT * FROM "only"') == {"only"}


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM only WHERE x=1",  # table literally named only
        "SELECT * FROM t JOIN only ON 1=1",
        "SELECT * FROM a..secrets",
        "SELECT * FROM .secrets",
        "SELECT * FROM secrets.",
        "SELECT * FROM t, LATERAL (SELECT * FROM secrets) s",
        "SELECT * FROM TABLE(secrets)",
        "SELECT * FROM @secrets",
    ],
)
def test_edge_ambiguous_table_position_fails_closed(sql):
    assert read_tables(sql) is None


def test_edge_disguised_keywords_and_tables_are_seen():
    # Zero-width / fullwidth disguises: the normalized reading must
    # contribute its tables and its deny reasons.
    assert "secrets" in read_tables("SELECT * FR\u200bOM secrets")
    assert "secrets" in read_tables("SELECT * FROM sec\u200brets")
    assert "secrets" in read_tables(
        "SELECT * FROM \uff53\uff45\uff43\uff52\uff45\uff54\uff53"
    )
    assert classify_sql("SELECT 1 DR\u200bOP TABLE t") is not None
