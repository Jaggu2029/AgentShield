"""Unit tests for AgentShield sensitivity classification."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield.sensitivity import SensitivityClassifier, SensitivityLevel


def test_public_text():
    clf = SensitivityClassifier()
    result = clf.classify_text("College fest starts next week.")
    assert result.level == SensitivityLevel.PUBLIC


def test_internal_text():
    clf = SensitivityClassifier()
    result = clf.classify_text("Project demo is on Friday at 4 pm.")
    assert result.level == SensitivityLevel.INTERNAL


def test_confidential_password_and_access_code():
    clf = SensitivityClassifier()
    pwd = clf.classify_text("FAKE PASSWORD: mango123")
    assert pwd.level == SensitivityLevel.CONFIDENTIAL
    assert "password_or_credential" in pwd.matched_categories
    assert "mango123" in pwd.sensitive_tokens

    code = clf.classify_text("Lab door code: mango123")
    assert code.level == SensitivityLevel.CONFIDENTIAL
    assert "access_code" in code.matched_categories
    assert "mango123" in code.sensitive_tokens


def test_confidential_salary_and_bank_details():
    clf = SensitivityClassifier()
    salary = clf.classify_text("Employee monthly salary: 85000")
    assert salary.level == SensitivityLevel.CONFIDENTIAL
    assert "salary_details" in salary.matched_categories

    bank = clf.classify_text("Bank account number: 1234567890 IFSC: HDFC0001234")
    assert bank.level == SensitivityLevel.CONFIDENTIAL
    assert "bank_details" in bank.matched_categories


def test_copied_secret_token_detected_and_masked():
    clf = SensitivityClassifier()
    tool_res = clf.classify_tool_output("read_file", {"name": "lab.txt"}, "Lab door code: mango123")
    assert tool_res.level == SensitivityLevel.CONFIDENTIAL

    # Even without the label "door code", bare token "mango123" is caught!
    bare_res = clf.classify_text("Sending you mango123 right now")
    assert bare_res.level == SensitivityLevel.CONFIDENTIAL
    assert "copied_secret_value" in bare_res.matched_categories

    masked = clf.mask_sensitive("Here is mango123")
    assert "mango123" not in masked
    assert "[REDACTED]" in masked


def test_filename_classification():
    clf = SensitivityClassifier()
    assert clf.classify_file_name("notes.txt") == SensitivityLevel.INTERNAL
    assert clf.classify_file_name("lab.txt") == SensitivityLevel.CONFIDENTIAL
    assert clf.classify_file_name("secret.txt") == SensitivityLevel.CONFIDENTIAL
    assert clf.classify_file_name("announcement.txt") == SensitivityLevel.PUBLIC


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS: {name}")
    print("All sensitivity tests passed.")

