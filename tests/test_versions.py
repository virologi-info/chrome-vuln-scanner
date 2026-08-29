import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "chrome-vuln-checker.py"
spec = importlib.util.spec_from_file_location("chrome_vuln_checker", MODULE_PATH)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def test_invalid_version_is_unknown_not_safe():
    assert checker.compare_version("not-a-version", "152.0.7977.65") == "UNKNOWN"
    result = checker.check_vulns("not-a-version")[0]
    assert result["status"] == "UNKNOWN"
    assert result["vulnerable"] is None


def test_old_version_is_vulnerable():
    assert checker.compare_version("151.0.0.0", "152.0.7977.65") == "VULNERABLE"


def test_fixed_or_newer_is_not_vulnerable():
    assert checker.compare_version("152.0.7977.65", "152.0.7977.65") == "NOT_VULNERABLE"
    assert checker.compare_version("153.0.1.1", "152.0.7977.65") == "NOT_VULNERABLE"


def test_html_escapes_user_supplied_version():
    results = checker.check_vulns("<script>alert(1)</script>")
    report = checker.render_html("<script>alert(1)</script>", results)
    assert "<script>alert(1)</script>" not in report
    assert "&lt;script&gt;" in report
