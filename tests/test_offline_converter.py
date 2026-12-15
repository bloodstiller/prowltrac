"""
Tests for the offline prowltrac.py converter and extended grouping strategies.

Covers the acceptance criteria:
  1. Valid Prowler OCSF input
  2. Empty OCSF input
  3. Malformed JSON
  4. Missing optional fields
  5. Unknown severity
  6. PASS finding filtering
  7. FAIL finding filtering
  8. Multiple identical findings
  9. Same check across multiple AWS regions
 10. Same check across multiple AWS accounts
 11. Same check across multiple availability zones
 12. Same check affecting multiple resources
 13. Same resource reported repeatedly
 14. Different checks with similar titles
 15. Different cloud providers using identical check identifiers
 16. Global AWS resources
 17. Resources without ARNs
 18. Multiple resources within one OCSF record
 19. Large input files
 20. Deterministic output ordering
 21. Correct PTRAC severity mapping
 22. Correct affected-resource mapping
 23. Preservation of recommendations
 24. Preservation of references
 25. No network access during offline conversion
 26. PTRAC generation and structural validation
 27. Round-trip validation against PTRAC structure
 28. Backwards compatibility with existing functionality
"""

import json
import sys
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import pytest

from src.converter import (
    GROUPING_STRATEGIES,
    GroupedFinding,
    check_key,
    group_findings,
    prowler_status,
)
from src.ocsf_parser import OCSFFinding, OCSFParser
from src.ptrac import (
    DEFAULT_DOC_VERSION,
    build_ptrac,
    generate_flaw_id,
    validate_doc_version,
    write_ptrac,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sample_ocsf.json"
VERSION = "2.10.1"
NOW = 1_700_000_000.0


def _make_finding(
    check_id="s3_check",
    check_title="S3 bucket check",
    status="FAIL",
    severity="High",
    severity_id=4,
    account_uid="111111111111",
    account_name="prod-account",
    region="eu-west-1",
    provider="aws",
    resource_uid="arn:aws:s3:::bucket-a",
    resource_name="bucket-a",
    resource_type="S3Bucket",
    message=None,
    remediation_text="Fix the bucket.",
    remediation_url="https://docs.aws.example/fix",
    risk="Data exposure risk.",
    description="Check that S3 bucket is secure.",
    references=None,
):
    if message is None:
        message = f"S3 Bucket {resource_name} from account {account_name} is insecure."
    raw = {
        "message": message,
        "status_code": status,
        "status": "New",
        "status_id": 1,
        "severity": severity,
        "severity_id": severity_id,
        "category_name": "Findings",
        "class_name": "Detection Finding",
        "finding_info": {
            "title": check_title,
            "desc": description,
            "uid": f"prowler-{provider}-{check_id}-{resource_name}",
        },
        "risk_details": risk,
        "metadata": {
            "event_code": check_id,
            "product": {"name": "Prowler", "version": "5.4.0"},
        },
        "remediation": {
            "desc": remediation_text,
            "references": [remediation_url] if remediation_url else [],
        },
        "cloud": {
            "provider": provider,
            "region": region,
            "account": {"uid": account_uid, "name": account_name},
        },
        "resources": [
            {
                "uid": resource_uid,
                "name": resource_name,
                "type": resource_type,
                "region": region,
            }
        ],
    }
    if references:
        raw["references"] = references
    return raw


def _parse(*raws):
    parser = OCSFParser()
    return [parser._parse_finding(r) for r in raws if r is not None]


def _build(findings, strategy="check", **kwargs):
    defaults = dict(
        report_name="Test Report",
        client_name="Test Client",
        doc_version=VERSION,
        now=NOW,
        strategy=strategy,
    )
    defaults.update(kwargs)
    return build_ptrac(findings, **defaults)


def _write_ocsf(tmp_path, records, name="input.ocsf.json"):
    path = tmp_path / name
    path.write_text(json.dumps(records), encoding="utf-8")
    return path


def _run_cli(argv):
    import prowltrac

    with patch(
        "src.auth.auth_handler.AuthHandler.authenticate",
        side_effect=AssertionError("offline mode must not authenticate"),
    ), patch(
        "builtins.input",
        side_effect=AssertionError("offline mode must not prompt"),
    ):
        return prowltrac.main(argv)


# ==========================================================================
# 1. Valid Prowler OCSF input
# ==========================================================================

class TestValidOCSFInput:
    def test_parses_fixture_file(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        assert len(findings) == 3
        assert all(isinstance(f, OCSFFinding) for f in findings)

    def test_produces_ptrac(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        assert len(ptrac["flaws_array"]) > 0

    def test_cli_produces_ptrac(self, tmp_path):
        out = tmp_path / "out.ptrac"
        rc = _run_cli(["--input", str(FIXTURE), "--output", str(out)])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) > 0


# ==========================================================================
# 2. Empty OCSF input
# ==========================================================================

class TestEmptyInput:
    def test_empty_array(self, tmp_path):
        path = _write_ocsf(tmp_path, [])
        rc = _run_cli(["--input", str(path), "--output", str(tmp_path / "out.ptrac")])
        assert rc == 1  # no findings to parse

    def test_empty_findings_after_filter(self):
        findings = _parse(_make_finding(status="PASS"))
        ptrac = _build(findings)
        assert ptrac["flaws_array"] == []


# ==========================================================================
# 3. Malformed JSON
# ==========================================================================

class TestMalformedJSON:
    def test_invalid_json(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{invalid json", encoding="utf-8")
        rc = _run_cli(["--input", str(path), "--output", str(tmp_path / "out.ptrac")])
        assert rc == 1

    def test_strict_mode_fails_on_bad_records(self, tmp_path):
        records = [
            _make_finding(),
            {"bad": "record"},  # missing required fields
        ]
        path = _write_ocsf(tmp_path, records)
        rc = _run_cli([
            "--input", str(path),
            "--output", str(tmp_path / "out.ptrac"),
            "--strict",
        ])
        assert rc == 1


# ==========================================================================
# 4. Missing optional fields
# ==========================================================================

class TestMissingOptionalFields:
    def test_minimal_finding(self):
        raw = {
            "message": "Minimal finding",
            "severity_id": 4,
            "severity": "High",
            "status": "Failed",
            "status_id": 1,
            "status_code": "FAIL",
        }
        findings = _parse(raw)
        assert len(findings) == 1
        ptrac = _build(findings)
        assert len(ptrac["flaws_array"]) == 1

    def test_no_cloud_info(self):
        raw = {
            "message": "No cloud data",
            "severity_id": 3,
            "severity": "Medium",
            "status": "Failed",
            "status_id": 1,
            "status_code": "FAIL",
            "metadata": {"event_code": "generic_check"},
        }
        findings = _parse(raw)
        ptrac = _build(findings)
        assert len(ptrac["flaws_array"]) == 1


# ==========================================================================
# 5. Unknown severity
# ==========================================================================

class TestUnknownSeverity:
    def test_unknown_severity_text(self):
        raw = {
            "message": "Unknown sev",
            "severity_id": 99,
            "severity": "Alien",
            "status": "Failed",
            "status_id": 1,
            "status_code": "FAIL",
            "metadata": {"event_code": "check_x"},
        }
        findings = _parse(raw)
        ptrac = _build(findings)
        flaw = ptrac["flaws_array"][0]
        assert flaw["severity"] == "Informational"
        assert flaw["sev"] == 4  # Informational index

    def test_unknown_does_not_map_to_high(self):
        raw = {
            "message": "Zero sev",
            "severity_id": 0,
            "severity": "Unknown",
            "status": "Failed",
            "status_id": 1,
            "status_code": "FAIL",
            "metadata": {"event_code": "check_y"},
        }
        findings = _parse(raw)
        ptrac = _build(findings)
        assert ptrac["flaws_array"][0]["severity"] != "High"


# ==========================================================================
# 6. PASS finding filtering
# ==========================================================================

class TestPassFiltering:
    def test_pass_excluded_by_default(self):
        findings = _parse(
            _make_finding(status="FAIL", check_id="a"),
            _make_finding(status="PASS", check_id="b"),
        )
        groups = group_findings(findings)
        assert len(groups) == 1
        assert groups[0].key == "a"

    def test_pass_never_in_ptrac(self):
        findings = _parse(
            _make_finding(status="FAIL", check_id="a"),
            _make_finding(status="PASS", check_id="b"),
        )
        ptrac = _build(findings)
        titles = [f["title"] for f in ptrac["flaws_array"]]
        assert len(titles) == 1


# ==========================================================================
# 7. FAIL finding filtering
# ==========================================================================

class TestFailFiltering:
    def test_fail_included(self):
        findings = _parse(_make_finding(status="FAIL"))
        groups = group_findings(findings)
        assert len(groups) == 1

    def test_severity_filter_via_cli(self, tmp_path):
        records = [
            _make_finding(status="FAIL", severity="Critical", severity_id=5, check_id="crit"),
            _make_finding(status="FAIL", severity="Low", severity_id=2, check_id="low"),
        ]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "out.ptrac"
        rc = _run_cli([
            "--input", str(path),
            "--output", str(out),
            "--severity", "critical",
            "--force",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 1
        assert ptrac["flaws_array"][0]["severity"] == "Critical"


# ==========================================================================
# 8. Multiple identical findings
# ==========================================================================

class TestIdenticalFindings:
    def test_identical_findings_consolidated(self):
        raw = _make_finding()
        findings = _parse(raw, deepcopy(raw), deepcopy(raw))
        groups = group_findings(findings)
        assert len(groups) == 1
        assert len(groups[0].resources) == 1  # same resource deduped


# ==========================================================================
# 9. Same check across multiple AWS regions
# ==========================================================================

class TestCrossRegion:
    def test_check_grouped_across_regions(self):
        findings = _parse(
            _make_finding(region="eu-west-1", resource_uid="arn:aws:s3:::b1", resource_name="b1"),
            _make_finding(region="eu-west-2", resource_uid="arn:aws:s3:::b2", resource_name="b2"),
            _make_finding(region="us-east-1", resource_uid="arn:aws:s3:::b3", resource_name="b3"),
        )
        groups = group_findings(findings, strategy="check")
        assert len(groups) == 1
        assert len(groups[0].resources) == 3

    def test_account_check_still_groups_across_regions(self):
        findings = _parse(
            _make_finding(region="eu-west-1", resource_uid="arn:aws:s3:::b1", resource_name="b1"),
            _make_finding(region="eu-west-2", resource_uid="arn:aws:s3:::b2", resource_name="b2"),
        )
        groups = group_findings(findings, strategy="account-check")
        assert len(groups) == 1
        assert len(groups[0].resources) == 2


# ==========================================================================
# 10. Same check across multiple AWS accounts
# ==========================================================================

class TestCrossAccount:
    def test_check_grouped_across_accounts(self):
        findings = _parse(
            _make_finding(account_uid="111111111111", resource_uid="b1", resource_name="b1"),
            _make_finding(account_uid="222222222222", resource_uid="b2", resource_name="b2"),
            _make_finding(account_uid="333333333333", resource_uid="b3", resource_name="b3"),
        )
        groups = group_findings(findings, strategy="check")
        assert len(groups) == 1
        assert len(groups[0].resources) == 3

    def test_account_check_separates_accounts(self):
        findings = _parse(
            _make_finding(account_uid="111111111111", resource_uid="b1", resource_name="b1"),
            _make_finding(account_uid="222222222222", resource_uid="b2", resource_name="b2"),
        )
        groups = group_findings(findings, strategy="account-check")
        assert len(groups) == 2


# ==========================================================================
# 11. Same check across multiple availability zones
# ==========================================================================

class TestCrossAZ:
    def test_az_distinguished_from_region(self):
        findings = _parse(
            _make_finding(
                region="eu-west-1a",
                resource_uid="vol-aaa",
                resource_name="vol-aaa",
            ),
            _make_finding(
                region="eu-west-1b",
                resource_uid="vol-bbb",
                resource_name="vol-bbb",
            ),
        )
        groups = group_findings(findings, strategy="check")
        assert len(groups) == 1
        regions = [r.region for r in groups[0].resources]
        assert "eu-west-1a" in regions
        assert "eu-west-1b" in regions


# ==========================================================================
# 12. Same check affecting multiple resources
# ==========================================================================

class TestMultiResource:
    def test_all_resources_preserved(self):
        findings = _parse(
            *[
                _make_finding(resource_uid=f"arn:r{i}", resource_name=f"r{i}")
                for i in range(10)
            ]
        )
        groups = group_findings(findings)
        assert len(groups) == 1
        assert len(groups[0].resources) == 10


# ==========================================================================
# 13. Same resource reported repeatedly
# ==========================================================================

class TestDuplicateResource:
    def test_same_resource_listed_once(self):
        findings = _parse(
            _make_finding(resource_uid="arn:aws:s3:::b1", resource_name="b1"),
            _make_finding(resource_uid="arn:aws:s3:::b1", resource_name="b1"),
            _make_finding(resource_uid="arn:aws:s3:::b1", resource_name="b1"),
        )
        groups = group_findings(findings)
        assert len(groups) == 1
        assert len(groups[0].resources) == 1


# ==========================================================================
# 14. Different checks with similar titles
# ==========================================================================

class TestSimilarTitles:
    def test_different_checks_not_merged(self):
        findings = _parse(
            _make_finding(
                check_id="s3_public_read",
                check_title="S3 bucket check",
                resource_uid="b1",
                resource_name="b1",
            ),
            _make_finding(
                check_id="s3_public_write",
                check_title="S3 bucket check",
                resource_uid="b2",
                resource_name="b2",
            ),
        )
        groups = group_findings(findings)
        assert len(groups) == 2

    def test_similar_titles_get_unique_names(self):
        findings = _parse(
            _make_finding(check_id="check_a", check_title="Same Title", resource_uid="r1"),
            _make_finding(check_id="check_b", check_title="Same Title", resource_uid="r2"),
        )
        ptrac = _build(findings)
        titles = {f["title"] for f in ptrac["flaws_array"]}
        assert len(titles) == 2


# ==========================================================================
# 15. Different cloud providers using identical check identifiers
# ==========================================================================

class TestCrossProvider:
    def test_same_check_id_different_providers_grouped_by_check(self):
        findings = _parse(
            _make_finding(check_id="iam_check", provider="aws", resource_uid="r1"),
            _make_finding(check_id="iam_check", provider="gcp", resource_uid="r2"),
        )
        # "check" strategy groups by check_key which uses metadata.event_code
        groups = group_findings(findings, strategy="check")
        # Same event_code means same group in check strategy
        assert len(groups) == 1

    def test_different_providers_separate_in_account_check(self):
        findings = _parse(
            _make_finding(
                check_id="iam_check",
                provider="aws",
                account_uid="111111111111",
                resource_uid="r1",
            ),
            _make_finding(
                check_id="iam_check",
                provider="gcp",
                account_uid="gcp-proj-1",
                resource_uid="r2",
            ),
        )
        groups = group_findings(findings, strategy="account-check")
        assert len(groups) == 2


# ==========================================================================
# 16. Global AWS resources
# ==========================================================================

class TestGlobalResources:
    def test_global_region_preserved(self):
        findings = _parse(
            _make_finding(
                region="aws-global",
                resource_uid="arn:aws:iam::111111111111:root",
                resource_name="root",
            )
        )
        groups = group_findings(findings)
        assert groups[0].resources[0].region == "aws-global"


# ==========================================================================
# 17. Resources without ARNs
# ==========================================================================

class TestNoARN:
    def test_resource_without_uid(self):
        raw = _make_finding()
        raw["resources"][0].pop("uid")
        findings = _parse(raw)
        ptrac = _build(findings)
        assert len(ptrac["flaws_array"]) == 1
        assets = ptrac["flaws_array"][0]["affected_assets"]
        assert len(assets) >= 1

    def test_no_resources_key_at_all(self):
        raw = {
            "message": "Account-level finding",
            "severity_id": 4,
            "severity": "High",
            "status": "Failed",
            "status_id": 1,
            "status_code": "FAIL",
            "metadata": {"event_code": "account_check"},
            "cloud": {
                "provider": "aws",
                "region": "eu-west-1",
                "account": {"uid": "111111111111"},
            },
        }
        findings = _parse(raw)
        ptrac = _build(findings)
        assert len(ptrac["flaws_array"]) == 1


# ==========================================================================
# 18. Multiple resources within one OCSF record
# ==========================================================================

class TestMultiResourceRecord:
    def test_first_resource_extracted(self):
        raw = _make_finding()
        raw["resources"] = [
            {"uid": "arn:r1", "name": "r1", "type": "S3Bucket"},
            {"uid": "arn:r2", "name": "r2", "type": "S3Bucket"},
        ]
        findings = _parse(raw)
        # Parser extracts first resource
        assert findings[0].resource_uid == "arn:r1"


# ==========================================================================
# 19. Large input files
# ==========================================================================

class TestLargeInput:
    def test_1000_findings(self, tmp_path):
        records = [
            _make_finding(
                check_id=f"check_{i % 50}",
                resource_uid=f"arn:r{i}",
                resource_name=f"r{i}",
                account_uid=f"{100000000000 + (i % 5)}",
                region=f"eu-west-{(i % 3) + 1}",
            )
            for i in range(1000)
        ]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "large.ptrac"
        rc = _run_cli(["--input", str(path), "--output", str(out), "--force"])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 50  # 50 unique checks
        total_assets = sum(
            len(f["affected_assets"]) for f in ptrac["flaws_array"]
        )
        assert total_assets == 1000


# ==========================================================================
# 20. Deterministic output ordering
# ==========================================================================

class TestDeterministic:
    def test_same_input_twice_same_output(self, tmp_path):
        records = [
            _make_finding(check_id="b", resource_uid="r2", resource_name="r2"),
            _make_finding(check_id="a", resource_uid="r1", resource_name="r1"),
            _make_finding(check_id="b", resource_uid="r3", resource_name="r3"),
        ]
        path = _write_ocsf(tmp_path, records)

        out1 = tmp_path / "run1.ptrac"
        out2 = tmp_path / "run2.ptrac"
        _run_cli(["--input", str(path), "--output", str(out1)])
        _run_cli(["--input", str(path), "--output", str(out2)])

        ptrac1 = json.loads(out1.read_text())
        ptrac2 = json.loads(out2.read_text())
        # Compare structure (excluding timestamps)
        for f1, f2 in zip(ptrac1["flaws_array"], ptrac2["flaws_array"]):
            assert f1["title"] == f2["title"]
            assert f1["severity"] == f2["severity"]
            assert sorted(f1["affected_assets"].keys()) == sorted(
                f2["affected_assets"].keys()
            )


# ==========================================================================
# 21. Correct PTRAC severity mapping
# ==========================================================================

class TestSeverityMapping:
    @pytest.mark.parametrize(
        "severity, severity_id, expected_sev_index",
        [
            ("Critical", 5, 0),
            ("High", 4, 1),
            ("Medium", 3, 2),
            ("Low", 2, 3),
            ("Informational", 1, 4),
        ],
    )
    def test_severity_to_sev_index(self, severity, severity_id, expected_sev_index):
        findings = _parse(
            _make_finding(
                severity=severity,
                severity_id=severity_id,
                check_id=f"check_{severity}",
            )
        )
        ptrac = _build(findings)
        flaw = ptrac["flaws_array"][0]
        assert flaw["severity"] == severity
        assert flaw["sev"] == expected_sev_index


# ==========================================================================
# 22. Correct affected-resource mapping
# ==========================================================================

class TestAffectedResourceMapping:
    def test_resources_in_ptrac_assets(self):
        findings = _parse(
            _make_finding(resource_uid="arn:aws:s3:::bucket-a", resource_name="bucket-a"),
            _make_finding(resource_uid="arn:aws:s3:::bucket-b", resource_name="bucket-b"),
        )
        ptrac = _build(findings)
        flaw = ptrac["flaws_array"][0]
        asset_names = sorted(a["asset"] for a in flaw["affected_assets"].values())
        assert asset_names == ["arn:aws:s3:::bucket-a", "arn:aws:s3:::bucket-b"]

    def test_assets_in_report_summary(self):
        findings = _parse(
            _make_finding(resource_uid="arn:r1", resource_name="r1"),
            _make_finding(resource_uid="arn:r2", resource_name="r2"),
        )
        ptrac = _build(findings)
        report_assets = ptrac["summary"]["ReportAssets"]
        assert len(report_assets) == 2


# ==========================================================================
# 23. Preservation of recommendations
# ==========================================================================

class TestRecommendations:
    def test_remediation_preserved(self):
        findings = _parse(
            _make_finding(remediation_text="Apply least privilege access.")
        )
        ptrac = _build(findings)
        assert "Apply least privilege access" in ptrac["flaws_array"][0]["recommendations"]


# ==========================================================================
# 24. Preservation of references
# ==========================================================================

class TestReferences:
    def test_reference_urls_preserved(self):
        findings = _parse(
            _make_finding(remediation_url="https://docs.aws.example/fix")
        )
        ptrac = _build(findings)
        assert "https://docs.aws.example/fix" in ptrac["flaws_array"][0]["references"]

    def test_duplicate_refs_deduped(self):
        findings = _parse(
            _make_finding(
                resource_uid="r1",
                resource_name="r1",
                remediation_url="https://same.url",
            ),
            _make_finding(
                resource_uid="r2",
                resource_name="r2",
                remediation_url="https://same.url",
            ),
        )
        ptrac = _build(findings)
        refs = ptrac["flaws_array"][0]["references"]
        assert refs.count("https://same.url") == 1


# ==========================================================================
# 25. No network access during offline conversion
# ==========================================================================

class TestNoNetwork:
    def test_offline_conversion_does_not_authenticate(self, tmp_path):
        out = tmp_path / "offline.ptrac"
        rc = _run_cli(["--input", str(FIXTURE), "--output", str(out)])
        assert rc == 0
        # _run_cli patches authenticate to raise AssertionError

    def test_no_requests_import_during_conversion(self, tmp_path):
        out = tmp_path / "offline2.ptrac"
        with patch.dict("sys.modules", {"requests": None}):
            # Even if requests is unavailable, offline conversion should work
            # (it doesn't need it)
            import prowltrac
            prowltrac.main(["--input", str(FIXTURE), "--output", str(out)])
        assert out.exists()


# ==========================================================================
# 26. PTRAC generation and structural validation
# ==========================================================================

class TestPtracStructure:
    def test_required_top_level_keys(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        assert set(ptrac.keys()) == {
            "report_info",
            "flaws_array",
            "summary",
            "evidence",
            "client_info",
        }

    def test_report_info_structure(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        ri = ptrac["report_info"]
        assert ri["doc_type"] == "report"
        assert ri["name"] == "Test Report"
        assert "tags" in ri

    def test_client_info_structure(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        ci = ptrac["client_info"]
        assert ci["doc_type"] == "client"
        assert ci["name"] == "Test Client"
        assert ci["tenant_id"] == 0

    def test_flaw_structure(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        for flaw in ptrac["flaws_array"]:
            assert flaw["doc_type"] == "flaw"
            assert flaw["source"] == "plextrac"
            assert flaw["visibility"] == "published"
            assert isinstance(flaw["flaw_id"], int)
            assert isinstance(flaw["data"], list)
            assert len(flaw["data"]) == 11
            assert "affected_assets" in flaw
            assert "fields" in flaw
            assert "risk_score" in flaw

    def test_ptrac_is_valid_json(self, tmp_path):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        path = write_ptrac(ptrac, tmp_path / "valid.ptrac")
        reloaded = json.loads(path.read_text(encoding="utf-8"))
        assert reloaded == ptrac


# ==========================================================================
# 27. Round-trip validation
# ==========================================================================

class TestRoundTrip:
    def test_write_and_reload(self, tmp_path):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = _build(findings)
        path = write_ptrac(ptrac, tmp_path / "round.ptrac")
        reloaded = json.loads(path.read_text(encoding="utf-8"))

        assert reloaded["report_info"] == ptrac["report_info"]
        assert reloaded["client_info"] == ptrac["client_info"]
        assert len(reloaded["flaws_array"]) == len(ptrac["flaws_array"])
        for orig, loaded in zip(ptrac["flaws_array"], reloaded["flaws_array"]):
            assert orig["title"] == loaded["title"]
            assert orig["flaw_id"] == loaded["flaw_id"]

    def test_default_doc_version_when_omitted(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = build_ptrac(
            findings,
            report_name="R",
            client_name="C",
            now=NOW,
        )
        for flaw in ptrac["flaws_array"]:
            assert flaw["doc_version"] == DEFAULT_DOC_VERSION


# ==========================================================================
# 28. Backwards compatibility
# ==========================================================================

class TestBackwardsCompat:
    def test_group_findings_default_strategy_is_check(self):
        findings = _parse(
            _make_finding(resource_uid="r1", resource_name="r1"),
            _make_finding(resource_uid="r2", resource_name="r2"),
        )
        # Calling without strategy argument (old interface)
        groups = group_findings(findings)
        assert len(groups) == 1

    def test_build_ptrac_with_explicit_version(self):
        findings = OCSFParser().parse_file(str(FIXTURE))
        ptrac = build_ptrac(
            findings,
            report_name="R",
            client_name="C",
            doc_version="2.10.1",
            now=NOW,
        )
        for flaw in ptrac["flaws_array"]:
            assert flaw["doc_version"] == "2.10.1"

    def test_old_simple_import_ptrac_still_works(self, tmp_path):
        """The existing simple_import.py --ptrac path still functions."""
        import simple_import

        out = tmp_path / "compat.ptrac"
        with patch.object(sys, "argv", [
            "simple_import.py",
            str(FIXTURE),
            "--filter", "all",
            "--ptrac", str(out),
            "--plextrac-version", VERSION,
        ]), patch(
            "src.auth.auth_handler.AuthHandler.authenticate",
            side_effect=AssertionError("offline"),
        ), patch(
            "builtins.input",
            side_effect=AssertionError("offline"),
        ):
            simple_import.main()

        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) > 0


# ==========================================================================
# Grouping strategy tests
# ==========================================================================

class TestGroupingStrategies:
    def test_check_strategy_groups_all(self):
        findings = _parse(
            _make_finding(account_uid="a1", region="r1", resource_uid="res1", resource_name="res1"),
            _make_finding(account_uid="a2", region="r2", resource_uid="res2", resource_name="res2"),
        )
        groups = group_findings(findings, strategy="check")
        assert len(groups) == 1

    def test_account_check_strategy(self):
        findings = _parse(
            _make_finding(account_uid="a1", resource_uid="res1", resource_name="res1"),
            _make_finding(account_uid="a1", resource_uid="res2", resource_name="res2"),
            _make_finding(account_uid="a2", resource_uid="res3", resource_name="res3"),
        )
        groups = group_findings(findings, strategy="account-check")
        assert len(groups) == 2
        # a1 group has 2 resources
        a1_group = next(g for g in groups if any(
            f.cloud_account_uid == "a1" for f in g.sources
        ))
        assert len(a1_group.resources) == 2

    def test_resource_check_strategy(self):
        findings = _parse(
            _make_finding(resource_uid="res1", resource_name="res1"),
            _make_finding(resource_uid="res1", resource_name="res1"),
            _make_finding(resource_uid="res2", resource_name="res2"),
        )
        groups = group_findings(findings, strategy="resource-check")
        assert len(groups) == 2

    def test_none_strategy_no_consolidation(self):
        findings = _parse(
            _make_finding(resource_uid="res1", resource_name="res1"),
            _make_finding(resource_uid="res2", resource_name="res2"),
        )
        groups = group_findings(findings, strategy="none")
        assert len(groups) == 2

    def test_invalid_strategy_raises(self):
        with pytest.raises(ValueError, match="Unknown grouping strategy"):
            group_findings([], strategy="invalid")

    def test_cli_group_by_account_check(self, tmp_path):
        records = [
            _make_finding(account_uid="a1", resource_uid="r1", resource_name="r1"),
            _make_finding(account_uid="a2", resource_uid="r2", resource_name="r2"),
        ]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "acct.ptrac"
        rc = _run_cli([
            "--input", str(path),
            "--output", str(out),
            "--group-by", "account-check",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 2

    def test_cli_group_by_none(self, tmp_path):
        records = [
            _make_finding(resource_uid="r1", resource_name="r1"),
            _make_finding(resource_uid="r2", resource_name="r2"),
        ]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "none.ptrac"
        rc = _run_cli([
            "--input", str(path),
            "--output", str(out),
            "--group-by", "none",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 2

    def test_no_deduplicate_flag_uses_none(self, tmp_path):
        records = [
            _make_finding(resource_uid="r1", resource_name="r1"),
            _make_finding(resource_uid="r2", resource_name="r2"),
        ]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "nodedup.ptrac"
        rc = _run_cli([
            "--input", str(path),
            "--output", str(out),
            "--no-deduplicate",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 2


# ==========================================================================
# CLI-specific tests
# ==========================================================================

class TestCLI:
    def test_dry_run_no_output_required(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        rc = _run_cli(["--input", str(path), "--dry-run"])
        assert rc == 0

    def test_missing_input_file(self):
        rc = _run_cli(["--input", "/nonexistent/file.json", "--output", "out.ptrac"])
        assert rc == 1

    def test_refuses_overwrite_without_force(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "exists.ptrac"
        out.write_text("keep")
        with pytest.raises(SystemExit):
            _run_cli(["--input", str(path), "--output", str(out)])
        assert out.read_text() == "keep"

    def test_force_overwrites(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "exists.ptrac"
        out.write_text("old")
        rc = _run_cli(["--input", str(path), "--output", str(out), "--force"])
        assert rc == 0
        assert json.loads(out.read_text())["flaws_array"]

    def test_summary_flag(self, tmp_path, capsys):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        rc = _run_cli([
            "--input", str(path),
            "--dry-run",
            "--summary",
        ])
        assert rc == 0
        captured = capsys.readouterr()
        assert "Processing Summary" in captured.out

    def test_custom_report_and_client_name(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "custom.ptrac"
        rc = _run_cli([
            "--input", str(path),
            "--output", str(out),
            "--report-name", "My Assessment",
            "--client-name", "ACME Corp",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert ptrac["report_info"]["name"] == "My Assessment"
        assert ptrac["client_info"]["name"] == "ACME Corp"

    def test_plextrac_version_flag(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        out = tmp_path / "versioned.ptrac"
        rc = _run_cli([
            "--input", str(path),
            "--output", str(out),
            "--plextrac-version", "2.15.3",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert ptrac["flaws_array"][0]["doc_version"] == "2.15.3"

    def test_invalid_severity_rejected(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records)
        rc = _run_cli([
            "--input", str(path),
            "--output", str(tmp_path / "out.ptrac"),
            "--severity", "critical,extreme",
        ])
        assert rc == 1

    def test_input_same_as_output_rejected(self, tmp_path):
        records = [_make_finding()]
        path = _write_ocsf(tmp_path, records, name="same.ptrac")
        rc = _run_cli(["--input", str(path), "--output", str(path), "--force"])
        assert rc == 1
