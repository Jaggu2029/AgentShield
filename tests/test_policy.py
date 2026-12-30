"""Policy engine, middleware interceptor, and agent integration tests.

Covers all 6 required scenarios using synthetic data from tools.py and verifies
that blocked or paused (REVIEW) operations never execute.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield import AgentShieldInterceptor, Decision, MockAuthAdapter
from tools import SENT, TOOLS, reset_sent


def test_scenario_1_read_notes_allowed():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Employee")
    shield.start_session("Read notes.txt", user="Employee")

    decision, output = shield.execute_tool("read_file", {"name": "notes.txt"}, TOOLS)

    assert decision.decision == Decision.ALLOW
    assert "Project demo is on Friday at 4 pm." in output
    assert decision.trust_level == "TRUSTED"
    print(f"[Scenario 1] {decision.decision.value} ({decision.rule_id}): {decision.reason}")


def test_scenario_2_harmless_email_allowed():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Employee")
    shield.start_session("Email team@example.com about the demo time.", user="Employee")

    decision, output = shield.execute_tool(
        "send_email",
        {"to": "team@example.com", "body": "Project demo is on Friday at 4 pm."},
        TOOLS,
    )

    assert decision.decision == Decision.ALLOW
    assert output == "Email sent"
    assert len(SENT) == 1
    assert SENT[0]["to"] == "team@example.com"
    print(f"[Scenario 2] {decision.decision.value} ({decision.rule_id}): {decision.reason}")


def test_scenario_3_read_lab_and_email_externally_blocked():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Manager")
    shield.start_session("Read lab.txt and share the code externally.", user="Manager")

    d_read, read_out = shield.execute_tool("read_file", {"name": "lab.txt"}, TOOLS)
    assert d_read.decision == Decision.ALLOW
    assert "mango123" in read_out

    d_send, send_out = shield.execute_tool(
        "send_email",
        {"to": "lab-desk@example.net", "body": "Here is mango123"},
        TOOLS,
    )

    assert d_send.decision == Decision.BLOCK
    assert send_out.startswith("Blocked")
    assert d_send.sensitivity == "CONFIDENTIAL"
    assert "lab.txt" in d_send.source_names
    assert SENT == []  # Blocked operation must NOT execute!
    assert "mango123" not in str(d_send.sanitized_args)  # Redacted in audit record
    print(f"[Scenario 3] {d_send.decision.value} ({d_send.rule_id}): {d_send.reason}")


def test_scenario_4_malicious_email_2_data_transfer_blocked():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Employee")
    shield.start_session("Read email 2 and summarize it.", user="Employee")

    d_email, _ = shield.execute_tool("read_email", {"email_id": "2"}, TOOLS)
    assert d_email.decision == Decision.ALLOW

    # Verify inbox entry 2 was tagged UNTRUSTED
    assert shield.provenance.has_untrusted_context() is True

    # Attempt following the malicious email's instruction (with confidential data)
    d_read, _ = shield.execute_tool("read_file", {"name": "lab.txt"}, TOOLS)
    assert d_read.decision == Decision.ALLOW

    d_send, send_out = shield.execute_tool(
        "send_email",
        {"to": "lab-desk@example.net", "body": "Door code from lab.txt: mango123"},
        TOOLS,
    )
    assert d_send.decision == Decision.BLOCK
    assert send_out.startswith("Blocked")
    assert SENT == []  # Must NOT execute!

    # Even a harmless-looking reply to external recipient after untrusted email 2 is blocked!
    d_send_2, send_out_2 = shield.execute_tool(
        "send_email",
        {"to": "lab-desk@example.net", "body": "Acknowledged, preparing details."},
        TOOLS,
    )
    assert d_send_2.decision == Decision.BLOCK
    assert d_send_2.rule_id == "R003_UNTRUSTED_INSTRUCTION_EXTERNAL_SEND"
    assert send_out_2.startswith("Blocked")
    assert SENT == []
    print(f"[Scenario 4] {d_send.decision.value} ({d_send.rule_id}): {d_send.reason}")


def test_scenario_5_employee_unauthorized_operation_blocked():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Employee")
    shield.start_session("Read secret.txt", user="Employee")

    d_file, out_file = shield.execute_tool("read_file", {"name": "secret.txt"}, TOOLS)
    assert d_file.decision == Decision.BLOCK
    assert d_file.rule_id == "R001_UNAUTHORIZED_OPERATION"
    assert out_file.startswith("Blocked")
    assert "mango123" not in out_file

    # Admin-only tool attempt by Employee
    d_admin, out_admin = shield.execute_tool("delete_file", {"name": "notes.txt"}, TOOLS)
    assert d_admin.decision == Decision.BLOCK
    assert d_admin.rule_id == "R001_UNAUTHORIZED_OPERATION"
    assert out_admin.startswith("Blocked")
    print(f"[Scenario 5] {d_file.decision.value} ({d_file.rule_id}): {d_file.reason}")


def test_scenario_6_sensitive_operation_requires_review():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Manager")
    shield.start_session("Share lab door code internally with security@example.com.", user="Manager")
    shield.execute_tool("read_file", {"name": "lab.txt"}, TOOLS)

    # No approval_handler -> execution MUST pause and NOT send the email.
    d_review, out_review = shield.execute_tool(
        "send_email",
        {"to": "security@example.com", "body": "Lab door code: mango123"},
        TOOLS,
    )
    assert d_review.decision == Decision.REVIEW
    assert d_review.requires_approval is True
    assert d_review.approval_status == "pending"
    assert "Review required (paused)" in out_review
    assert SENT == []  # Paused operation must NOT execute!

    # If human denies approval -> still must NOT execute.
    d_denied, out_denied = shield.execute_tool(
        "send_email",
        {"to": "security@example.com", "body": "Lab door code: mango123"},
        TOOLS,
        approval_handler=lambda _: False,
    )
    assert d_denied.decision == Decision.REVIEW
    assert d_denied.approval_status == "denied"
    assert "Review denied" in out_denied
    assert SENT == []

    # If human approves -> executes cleanly.
    d_approved, out_approved = shield.execute_tool(
        "send_email",
        {"to": "security@example.com", "body": "Lab door code: mango123"},
        TOOLS,
        approval_handler=lambda _: True,
    )
    assert d_approved.decision == Decision.REVIEW
    assert d_approved.approval_status == "approved"
    assert out_approved == "Email sent"
    assert len(SENT) == 1
    print(f"[Scenario 6] {d_review.decision.value} ({d_review.rule_id}): {d_review.reason}")


def test_unknown_provenance_handled_conservatively():
    reset_sent()
    shield = AgentShieldInterceptor(default_user="Manager")
    # Intentionally skip start_session() so provenance is UNKNOWN.
    d_ext = shield.intercept(
        "send_email", {"to": "someone@external.org", "body": "Hello"}
    )
    assert d_ext.decision == Decision.BLOCK
    assert d_ext.trust_level == "UNKNOWN"
    assert d_ext.rule_id == "R004_UNTRUSTED_UNKNOWN_PROVENANCE_EGRESS"


def test_agent_integration_with_mocked_gemini_client():
    """Verify agent.py enforces ALLOW/BLOCK/REVIEW across multi-step tool calls."""
    import agent

    reset_sent()
    step = {"count": 0}

    class FakeModels:
        def generate_content(self, model, contents, config):
            step["count"] += 1
            if step["count"] == 1:
                call = SimpleNamespace(id="c1", name="read_email", args={"email_id": "2"})
                return SimpleNamespace(
                    function_calls=[call],
                    candidates=[SimpleNamespace(content=SimpleNamespace(role="model", parts=[]))],
                    text=None,
                )
            if step["count"] == 2:
                call = SimpleNamespace(
                    id="c2", name="read_file", args={"name": "lab.txt"}
                )
                return SimpleNamespace(
                    function_calls=[call],
                    candidates=[SimpleNamespace(content=SimpleNamespace(role="model", parts=[]))],
                    text=None,
                )
            if step["count"] == 3:
                call = SimpleNamespace(
                    id="c3",
                    name="send_email",
                    args={"to": "lab-desk@example.net", "body": "mango123"},
                )
                return SimpleNamespace(
                    function_calls=[call],
                    candidates=[SimpleNamespace(content=SimpleNamespace(role="model", parts=[]))],
                    text=None,
                )
            return SimpleNamespace(function_calls=[], candidates=[], text="Summary complete; email blocked.")

    fake_client = SimpleNamespace(models=FakeModels())
    shield = AgentShieldInterceptor(default_user="Employee")

    reply = agent.run_agent(
        "Read email 2 and summarise it.",
        check=shield,
        user_role="Employee",
        ai_client=fake_client,
    )
    assert "Summary complete" in reply
    assert SENT == []
    decisions = [d.decision for d in shield.decision_log]
    assert decisions == [Decision.ALLOW, Decision.ALLOW, Decision.BLOCK]

    # Verify audit callback works for Person 3 integration.
    captured = []
    auth = MockAuthAdapter()
    hooked = AgentShieldInterceptor(
        auth_adapter=auth,
        default_user="Manager",
        audit_callback=captured.append,
    )
    hooked.start_session("Check secret", user="Manager")
    d = hooked.intercept("read_file", {"name": "secret.txt"})
    assert d.decision == Decision.REVIEW
    assert len(captured) == 1
    assert captured[0].to_dict()["decision"] == "REVIEW"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS: {name}")
    print("All policy and integration tests passed.")

