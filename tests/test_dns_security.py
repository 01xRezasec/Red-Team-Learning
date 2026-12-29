from __future__ import annotations

import pytest

from lab.dns_security import analyze_records, normalize_domain, normalize_selectors


def test_domain_normalization_and_validation():
    assert normalize_domain("Example.COM.") == "example.com"
    assert normalize_domain("bücher.example") == "xn--bcher-kva.example"
    for value in ("", "https://example.com", "example.com/path", "-bad.example", "bad..example", "192.0.2.10"):
        with pytest.raises(ValueError):
            normalize_domain(value)


def test_dkim_selectors_are_explicit_and_bounded():
    assert normalize_selectors(["selector1", "selector1", "s2"]) == ["selector1", "s2"]
    with pytest.raises(ValueError):
        normalize_selectors(["bad.selector"])
    with pytest.raises(ValueError):
        normalize_selectors([f"s{i}" for i in range(11)])


def test_missing_spf_and_dmarc_are_reported():
    report = analyze_records("example.com", {"TXT": [], "DMARC": [], "CAA": [], "NS": []})
    checks = {item["check"] for item in report["findings"]}
    assert {"spf:missing", "dmarc:missing", "caa:missing"} <= checks


def test_multiple_spf_records_are_high_severity():
    report = analyze_records("example.com", {
        "TXT": ["v=spf1 -all", "v=spf1 include:mail.example -all"],
        "DMARC": ["v=DMARC1; p=reject"], "CAA": ["0 issue \"ca.example\""],
        "NS": ["ns1.example", "ns2.example"]
    })
    item = next(item for item in report["findings"] if item["check"] == "spf:multiple")
    assert item["severity"] == "high"


def test_spf_softfail_is_not_mislabeled_as_vulnerability():
    report = analyze_records("example.com", {
        "TXT": ["v=spf1 include:mail.example ~all"],
        "DMARC": ["v=DMARC1; p=reject"], "CAA": ["0 issue \"ca.example\""],
        "NS": ["ns1.example", "ns2.example"]
    })
    item = next(item for item in report["findings"] if item["check"] == "spf:softfail")
    assert item["severity"] == "info"


def test_dmarc_monitor_mode_is_informational():
    report = analyze_records("example.com", {
        "TXT": ["v=spf1 -all"], "DMARC": ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
        "CAA": ["0 issue \"ca.example\""], "NS": ["ns1.example", "ns2.example"]
    })
    item = next(item for item in report["findings"] if item["check"] == "dmarc:monitor-only")
    assert item["severity"] == "info"


def test_explicit_dkim_selector_missing_is_informational():
    report = analyze_records("example.com", {
        "TXT": ["v=spf1 -all"], "DMARC": ["v=DMARC1; p=reject"],
        "CAA": ["0 issue \"ca.example\""], "NS": ["ns1.example", "ns2.example"],
        "DKIM:selector1": []
    })
    assert any(item["check"] == "dkim:not-found:selector1" for item in report["findings"])


def test_report_does_not_collect_generic_txt_verification_tokens():
    report = analyze_records("example.com", {
        "TXT": ["v=spf1 -all"], "DMARC": ["v=DMARC1; p=reject"],
        "CAA": [], "NS": ["ns1.example", "ns2.example"]
    })
    assert "google-site-verification" not in repr(report)



@pytest.mark.parametrize(
    ("domain_status", "expected_status"),
    [("not_found", "domain_not_found"), ("indeterminate", "dns_error")],
)
def test_dns_resolution_failure_skips_security_findings(domain_status, expected_status):
    report = analyze_records(
        "nonexistent.invalid",
        {"TXT": [], "DMARC": [], "CAA": [], "NS": []},
        {"domain_status": domain_status},
    )
    assert report["assessment_status"] == expected_status
    assert report["findings"] == []
    assert report["summary"]["finding_count"] == 0


def test_successful_domain_assessment_is_marked_completed():
    report = analyze_records(
        "example.com",
        {"TXT": [], "DMARC": [], "CAA": [], "NS": []},
        {"domain_status": "exists"},
    )
    assert report["assessment_status"] == "completed"
    assert {item["check"] for item in report["findings"]} >= {
        "spf:missing", "dmarc:missing", "caa:missing"
    }
