"""
Tests for the Prowler CSV parser (src/prowler_csv_parser.py).

Verifies that Prowler's 42-column CSV output is parsed into the same
OCSFFinding objects the OCSF JSON parser produces, so the downstream
pipeline (converter, grouper, ptrac builder) works unchanged.
"""

import json
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from src.converter import check_key, check_title, evidence_text, extract_references, extract_remediation, group_findings, prowler_status
from src.ocsf_parser import OCSFFinding
from src.prowler_csv_parser import ProwlerCSVParser
from src.ptrac import build_ptrac

FIXTURE = Path(__file__).parent / "fixtures" / "sample_prowler.csv"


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


def _write_csv(tmp_path, header, rows, name="input.csv"):
    path = tmp_path / name
    lines = [header] + rows
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


HEADER = (
    "AUTH_METHOD,TIMESTAMP,ACCOUNT_UID,ACCOUNT_NAME,ACCOUNT_EMAIL,"
    "ACCOUNT_ORGANIZATION_UID,ACCOUNT_ORGANIZATION_NAME,ACCOUNT_TAGS,"
    "FINDING_UID,PROVIDER,CHECK_ID,CHECK_TITLE,CHECK_TYPE,STATUS,"
    "STATUS_EXTENDED,MUTED,SERVICE_NAME,SUBSERVICE_NAME,SEVERITY,"
    "RESOURCE_TYPE,RESOURCE_UID,RESOURCE_NAME,RESOURCE_DETAILS,"
    "RESOURCE_TAGS,PARTITION,REGION,DESCRIPTION,RISK,RELATED_URL,"
    "REMEDIATION_RECOMMENDATION_TEXT,REMEDIATION_RECOMMENDATION_URL,"
    "REMEDIATION_CODE_NATIVEIAC,REMEDIATION_CODE_TERRAFORM,"
    "REMEDIATION_CODE_CLI,REMEDIATION_CODE_OTHER,COMPLIANCE,"
    "CATEGORIES,DEPENDS_ON,RELATED_TO,NOTES,PROWLER_VERSION,ADDITIONAL_URLS"
)

SAMPLE_ROW = (
    "profile: default,2026-12-10T09:15:00Z,111111111111,prod-account,"
    "admin@example.com,o-abc123,ExampleOrg,,"
    "prowler-aws-s3_check-111111111111-eu-west-1-b1,aws,s3_check,"
    "Ensure S3 buckets are secure,Software and Configuration Checks,FAIL,"
    "S3 Bucket b1 from account prod-account is insecure.,false,"
    "s3,,High,S3Bucket,arn:aws:s3:::b1,b1,,Environment=Prod,aws,eu-west-1,"
    "This check ensures S3 buckets are secure.,Data exposure risk.,"
    "https://docs.example.com/related,Fix the bucket.,"
    "https://docs.example.com/fix,,,aws s3api fix-it,,"
    "CIS-1.5: 2.1.1 | PCI-3.2.1: s3,security,,,,5.4.0,"
)


class TestBasicParsing:
    def test_parse_fixture(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        assert len(findings) == 7
        assert all(isinstance(f, OCSFFinding) for f in findings)

    def test_all_statuses_present(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        statuses = {prowler_status(f) for f in findings}
        assert statuses == {"FAIL", "PASS", "MANUAL"}

    def test_all_severities_parsed(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        sevs = {f.severity for f in findings}
        assert "Critical" in sevs
        assert "High" in sevs
        assert "Medium" in sevs
        assert "Low" in sevs

    def test_empty_csv(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [])
        findings = ProwlerCSVParser().parse_file(str(path))
        assert findings == []


class TestFieldMapping:
    def test_core_fields(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        findings = ProwlerCSVParser().parse_file(str(path))
        f = findings[0]

        assert f.message == "S3 Bucket b1 from account prod-account is insecure."
        assert f.severity == "High"
        assert f.severity_id == 4
        assert f.status_code == "FAIL"
        assert f.cloud_provider == "aws"
        assert f.cloud_region == "eu-west-1"
        assert f.cloud_account_uid == "111111111111"
        assert f.resource_uid == "arn:aws:s3:::b1"
        assert f.resource_name == "b1"
        assert f.resource_type == "S3Bucket"
        assert f.category_name == "s3"
        assert f.class_name == "Software and Configuration Checks"

    def test_compliance_frameworks_parsed(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        findings = ProwlerCSVParser().parse_file(str(path))
        assert "CIS-1.5: 2.1.1" in findings[0].compliance_frameworks
        assert "PCI-3.2.1: s3" in findings[0].compliance_frameworks


class TestRawDataStructure:
    """Verify raw_data matches the structure the converter reads via _dig()."""

    def test_check_key_from_csv(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert check_key(f) == "s3_check"

    def test_check_title_from_csv(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert check_title(f) == "Ensure S3 buckets are secure"

    def test_evidence_text_from_csv(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert "S3 Bucket b1" in evidence_text(f)

    def test_remediation_from_csv(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert extract_remediation(f.raw_data) == "Fix the bucket."

    def test_references_from_csv(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        refs = extract_references(f.raw_data)
        assert "https://docs.example.com/fix" in refs
        assert "https://docs.example.com/related" in refs

    def test_risk_in_raw_data(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert f.raw_data["risk_details"] == "Data exposure risk."

    def test_finding_uid_in_raw_data(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert f.raw_data["finding_info"]["uid"] == "prowler-aws-s3_check-111111111111-eu-west-1-b1"

    def test_account_name_in_raw_data(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert f.raw_data["cloud"]["account"]["name"] == "prod-account"


class TestSeverityMapping:
    @pytest.mark.parametrize(
        "text, expected_id",
        [
            ("Critical", 5),
            ("High", 4),
            ("Medium", 3),
            ("Low", 2),
            ("Informational", 1),
        ],
    )
    def test_severity_text_to_id(self, tmp_path, text, expected_id):
        row = SAMPLE_ROW.replace(",High,", f",{text},")
        path = _write_csv(tmp_path, HEADER, [row])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert f.severity_id == expected_id


class TestStatusMapping:
    def test_fail_status(self, tmp_path):
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert prowler_status(f) == "FAIL"

    def test_pass_status(self, tmp_path):
        row = SAMPLE_ROW.replace(",FAIL,", ",PASS,")
        path = _write_csv(tmp_path, HEADER, [row])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert prowler_status(f) == "PASS"

    def test_manual_status(self, tmp_path):
        row = SAMPLE_ROW.replace(",FAIL,", ",MANUAL,")
        path = _write_csv(tmp_path, HEADER, [row])
        f = ProwlerCSVParser().parse_file(str(path))[0]
        assert prowler_status(f) == "MANUAL"


class TestGroupingFromCSV:
    def test_same_check_consolidated(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        groups = group_findings(findings)
        s3_groups = [g for g in groups if g.key == "s3_bucket_public_access"]
        assert len(s3_groups) == 1
        assert len(s3_groups[0].resources) == 3

    def test_account_check_separates(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        groups = group_findings(findings, strategy="account-check")
        s3_groups = [g for g in groups if "s3_bucket_public_access" in g.key]
        assert len(s3_groups) == 2  # prod-account and dev-account

    def test_manual_check_separate(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        groups = group_findings(findings)
        manual = [g for g in groups if g.manual]
        assert len(manual) == 1
        assert "MANUAL:" in manual[0].title


class TestPtracFromCSV:
    def test_generates_valid_ptrac(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        ptrac = build_ptrac(
            findings,
            report_name="CSV Test",
            client_name="Test Client",
            doc_version="2.10.1",
        )
        assert len(ptrac["flaws_array"]) == 4
        for flaw in ptrac["flaws_array"]:
            assert flaw["doc_type"] == "flaw"
            assert flaw["id"] == flaw["flaw_id"]
            assert isinstance(flaw["affected_assets"], dict)

    def test_assets_match_csv_resources(self):
        findings = ProwlerCSVParser().parse_file(str(FIXTURE))
        ptrac = build_ptrac(
            findings,
            report_name="CSV Test",
            client_name="Test Client",
        )
        total_assets = sum(
            len(f["affected_assets"]) for f in ptrac["flaws_array"]
        )
        assert total_assets == 6


class TestCSVCLI:
    def test_cli_csv_produces_ptrac(self, tmp_path):
        out = tmp_path / "out.ptrac"
        rc = _run_cli([
            "--input", str(FIXTURE),
            "--output", str(out),
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 4

    def test_cli_csv_dry_run(self):
        rc = _run_cli([
            "--input", str(FIXTURE),
            "--dry-run",
        ])
        assert rc == 0

    def test_cli_csv_severity_filter(self, tmp_path):
        out = tmp_path / "crit.ptrac"
        rc = _run_cli([
            "--input", str(FIXTURE),
            "--output", str(out),
            "--severity", "critical",
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        for flaw in ptrac["flaws_array"]:
            assert flaw["severity"] in ("Critical",) or "MANUAL:" in flaw["title"]

    def test_cli_explicit_format_csv(self, tmp_path):
        out = tmp_path / "explicit.ptrac"
        rc = _run_cli([
            "--input", str(FIXTURE),
            "--output", str(out),
            "--input-format", "csv",
        ])
        assert rc == 0

    def test_cli_format_auto_detects_csv(self, tmp_path):
        out = tmp_path / "auto.ptrac"
        rc = _run_cli([
            "--input", str(FIXTURE),
            "--output", str(out),
            "--input-format", "auto",
        ])
        assert rc == 0

    def test_cli_json_still_works(self, tmp_path):
        json_fixture = Path(__file__).parent / "fixtures" / "sample_ocsf.json"
        out = tmp_path / "json.ptrac"
        rc = _run_cli([
            "--input", str(json_fixture),
            "--output", str(out),
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) > 0


class TestCSVEdgeCases:
    def test_missing_required_headers(self, tmp_path):
        path = _write_csv(tmp_path, "foo,bar,baz", ["1,2,3"])
        with pytest.raises(ValueError, match="missing required Prowler"):
            ProwlerCSVParser().parse_file(str(path))

    def test_empty_status_rows_skipped(self, tmp_path):
        row_no_status = SAMPLE_ROW.replace(",FAIL,", ",,")
        path = _write_csv(tmp_path, HEADER, [SAMPLE_ROW, row_no_status])
        findings = ProwlerCSVParser().parse_file(str(path))
        assert len(findings) == 1

    def test_quoted_fields_with_commas(self, tmp_path):
        row = SAMPLE_ROW.replace(
            "Data exposure risk.",
            '"Data exposure risk, including PII leakage."',
        )
        path = _write_csv(tmp_path, HEADER, [row])
        findings = ProwlerCSVParser().parse_file(str(path))
        assert "PII leakage" in findings[0].raw_data["risk_details"]

    def test_utf8_bom_handled(self, tmp_path):
        path = tmp_path / "bom.csv"
        content = "﻿" + HEADER + "\n" + SAMPLE_ROW
        path.write_text(content, encoding="utf-8")
        findings = ProwlerCSVParser().parse_file(str(path))
        assert len(findings) == 1

    def test_missing_optional_columns(self, tmp_path):
        minimal_header = "CHECK_ID,STATUS,SEVERITY,STATUS_EXTENDED"
        minimal_row = "s3_check,FAIL,High,Bucket is insecure."
        path = _write_csv(tmp_path, minimal_header, [minimal_row])
        findings = ProwlerCSVParser().parse_file(str(path))
        assert len(findings) == 1
        assert findings[0].severity == "High"
        assert check_key(findings[0]) == "s3_check"


COMPLIANCE_FIXTURE = Path(__file__).parent / "fixtures" / "sample_prowler_compliance.csv"


class TestComplianceCSV:
    def test_parse_compliance_fixture(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        assert len(findings) == 5
        assert all(isinstance(f, OCSFFinding) for f in findings)

    def test_semicolon_delimiter_detected(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        assert len(findings) > 0

    def test_statuses_present(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        statuses = {prowler_status(f) for f in findings}
        assert statuses == {"FAIL", "PASS", "MANUAL"}

    def test_check_id_mapped(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        keys = {check_key(f) for f in findings}
        assert "iam_root_mfa_enabled" in keys
        assert "s3_bucket_policy_ssl_requests_only" in keys

    def test_check_title_includes_requirement_id(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        iam_finding = [f for f in findings if check_key(f) == "iam_root_mfa_enabled"][0]
        title = check_title(iam_finding)
        assert "1.5" in title

    def test_compliance_framework_populated(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        for f in findings:
            assert len(f.compliance_frameworks) > 0
            assert any("cis_7.0_aws" in cf for cf in f.compliance_frameworks)

    def test_remediation_from_compliance(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        iam_finding = [f for f in findings if check_key(f) == "iam_root_mfa_enabled"][0]
        remed = extract_remediation(iam_finding.raw_data)
        assert "MFA" in remed or "Sign in" in remed

    def test_references_from_compliance(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        iam_finding = [f for f in findings if check_key(f) == "iam_root_mfa_enabled"][0]
        refs = extract_references(iam_finding.raw_data)
        assert any("docs.aws.amazon.com" in r for r in refs)

    def test_severity_from_profile_level1(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        iam_finding = [f for f in findings if check_key(f) == "iam_root_mfa_enabled"][0]
        assert iam_finding.severity == "High"

    def test_severity_from_profile_level2(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        s3_finding = [f for f in findings if check_key(f) == "s3_bucket_policy_ssl_requests_only"][0]
        assert s3_finding.severity == "Medium"

    def test_account_uid_mapped(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        for f in findings:
            assert f.cloud_account_uid == "825999268405"

    def test_provider_mapped(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        for f in findings:
            assert f.cloud_provider == "aws"

    def test_resource_uid_mapped(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        iam_finding = [f for f in findings if check_key(f) == "iam_root_mfa_enabled"][0]
        assert "root" in iam_finding.resource_uid

    def test_grouping_consolidates_same_check(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        groups = group_findings(findings)
        s3_groups = [g for g in groups if g.key == "s3_bucket_policy_ssl_requests_only"]
        assert len(s3_groups) == 1
        assert len(s3_groups[0].resources) == 2

    def test_ptrac_from_compliance(self, tmp_path):
        out = tmp_path / "compliance.ptrac"
        rc = _run_cli([
            "--input", str(COMPLIANCE_FIXTURE),
            "--output", str(out),
        ])
        assert rc == 0
        ptrac = json.loads(out.read_text())
        assert len(ptrac["flaws_array"]) == 3
        for flaw in ptrac["flaws_array"]:
            assert flaw["id"] == flaw["flaw_id"]

    def test_risk_from_rationale(self):
        findings = ProwlerCSVParser().parse_file(str(COMPLIANCE_FIXTURE))
        iam_finding = [f for f in findings if check_key(f) == "iam_root_mfa_enabled"][0]
        assert "risk_details" in iam_finding.raw_data
        assert "root" in iam_finding.raw_data["risk_details"].lower()
