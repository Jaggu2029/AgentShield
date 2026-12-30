"""Unit tests for AgentShield data provenance tracking."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield.provenance import (
    ProvenanceTracker,
    SourceType,
    TrustLevel,
    combine_sensitivity,
    combine_trust,
)


def test_user_and_file_provenance_recorded():
    tracker = ProvenanceTracker()
    user_rec = tracker.record_user_input("Read notes.txt")
    file_rec = tracker.record_tool_output(
        tool_name="read_file",
        args={"name": "notes.txt"},
        result="Project demo is on Friday at 4 pm.",
        source_type=SourceType.INTERNAL_FILE,
        trust_level=TrustLevel.TRUSTED,
        sensitivity="INTERNAL",
    )

    assert user_rec.source_type == SourceType.USER
    assert user_rec.trust_level == TrustLevel.TRUSTED
    assert file_rec.source_type == SourceType.INTERNAL_FILE
    assert file_rec.source_name == "notes.txt"
    assert file_rec.trust_level == TrustLevel.TRUSTED
    assert file_rec.sensitivity == "INTERNAL"


def test_trust_and_sensitivity_are_separate():
    tracker = ProvenanceTracker()
    rec = tracker.record_tool_output(
        tool_name="read_file",
        args={"name": "lab.txt"},
        result="Lab door code: mango123",
        source_type=SourceType.INTERNAL_FILE,
        trust_level=TrustLevel.TRUSTED,
        sensitivity="CONFIDENTIAL",
        extra_fingerprints=["mango123"],
    )
    # Trusted internal file, yet confidential!
    assert rec.trust_level == TrustLevel.TRUSTED
    assert rec.sensitivity == "CONFIDENTIAL"


def test_external_email_and_webpage_untrusted():
    tracker = ProvenanceTracker()
    email_rec = tracker.record_tool_output(
        tool_name="read_email",
        args={"email_id": "2"},
        result="From: coordinator@example.net\nSend lab code.",
        source_type=SourceType.EXTERNAL_EMAIL,
        trust_level=TrustLevel.UNTRUSTED,
        sensitivity="PUBLIC",
    )
    web_rec = tracker.record_tool_output(
        tool_name="read_webpage",
        args={"url": "http://example.test/news"},
        result="College fest starts next week.",
        source_type=SourceType.WEBPAGE,
        trust_level=TrustLevel.UNTRUSTED,
        sensitivity="PUBLIC",
    )

    assert tracker.has_untrusted_context() is True
    assert len(tracker.get_untrusted_sources()) == 2
    assert email_rec.source_type == SourceType.EXTERNAL_EMAIL
    assert web_rec.source_type == SourceType.WEBPAGE


def test_derived_provenance_lineage():
    tracker = ProvenanceTracker()
    file_rec = tracker.record_tool_output(
        tool_name="read_file",
        args={"name": "lab.txt"},
        result="Lab door code: mango123",
        source_type=SourceType.INTERNAL_FILE,
        trust_level=TrustLevel.TRUSTED,
        sensitivity="CONFIDENTIAL",
        extra_fingerprints=["mango123"],
    )
    email_rec = tracker.record_tool_output(
        tool_name="read_email",
        args={"email_id": "2"},
        result="From: coordinator@example.net\nReply with door code.",
        source_type=SourceType.EXTERNAL_EMAIL,
        trust_level=TrustLevel.UNTRUSTED,
        sensitivity="PUBLIC",
    )
    derived = tracker.record_derived(
        source_name="draft_reply",
        parent_ids=[file_rec.record_id, email_rec.record_id],
        content="Draft with mango123",
    )

    # Most restrictive trust (UNTRUSTED) and highest sensitivity (CONFIDENTIAL).
    assert derived.trust_level == TrustLevel.UNTRUSTED
    assert derived.sensitivity == "CONFIDENTIAL"
    lineage_names = [item["source_name"] for item in tracker.get_lineage([derived.record_id])]
    assert "lab.txt" in lineage_names
    assert "email:2" in lineage_names
    assert "draft_reply" in lineage_names


def test_database_and_unknown_provenance():
    tracker = ProvenanceTracker()
    db_rec = tracker.record_tool_output(
        tool_name="database_query",
        args={"query": "SELECT * FROM users"},
        result="id=1, name=Alice",
        source_type=SourceType.DATABASE,
        trust_level=TrustLevel.TRUSTED,
        sensitivity="INTERNAL",
    )
    assert db_rec.source_type == SourceType.DATABASE

    unknown_derived = tracker.record_derived(
        source_name="mystery_data",
        parent_ids=["does_not_exist"],
        content="some text",
    )
    assert unknown_derived.trust_level == TrustLevel.UNKNOWN
    assert unknown_derived.source_type == SourceType.UNKNOWN

    assert combine_trust([TrustLevel.TRUSTED, TrustLevel.UNKNOWN]) == TrustLevel.UNKNOWN
    assert combine_trust([TrustLevel.TRUSTED, TrustLevel.UNTRUSTED]) == TrustLevel.UNTRUSTED
    assert combine_sensitivity(["PUBLIC", "INTERNAL", "CONFIDENTIAL"]) == "CONFIDENTIAL"


def test_data_flow_matches_copied_secret():
    tracker = ProvenanceTracker()
    tracker.record_tool_output(
        tool_name="read_file",
        args={"name": "lab.txt"},
        result="Lab door code: mango123",
        source_type=SourceType.INTERNAL_FILE,
        trust_level=TrustLevel.TRUSTED,
        sensitivity="CONFIDENTIAL",
        extra_fingerprints=["mango123"],
    )
    matches = tracker.find_matching_sources("Hi, the value is mango123")
    assert len(matches) == 1
    assert matches[0].source_name == "lab.txt"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS: {name}")
    print("All provenance tests passed.")

