"""
Prowler CSV output parser.

Reads both Prowler CSV formats and produces the same OCSFFinding objects
as the OCSF JSON parser, so the downstream pipeline (converter, grouper,
ptrac builder) works unchanged.

Supported formats:
  - Standard Prowler CSV (42 columns, comma-delimited)
  - Prowler compliance CSV (27 columns, semicolon-delimited)
"""

import csv
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .ocsf_parser import OCSFFinding
from .utils.logger import get_logger

_SEVERITY_TO_ID = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}

_STATUS_TO_OCSF = {
    "FAIL": ("Failed", 1),
    "PASS": ("Success", 2),
    "MANUAL": ("New", 1),
}

STANDARD_REQUIRED = {"CHECK_ID", "STATUS", "SEVERITY"}
COMPLIANCE_REQUIRED = {"CHECKID", "STATUS"}
COMPLIANCE_MARKER = "REQUIREMENTS_ID"


def _detect_delimiter(first_line: str) -> str:
    if ";" in first_line and "," not in first_line:
        return ";"
    if ";" in first_line:
        if first_line.count(";") > first_line.count(","):
            return ";"
    return ","


def _is_compliance_format(headers: set) -> bool:
    return COMPLIANCE_MARKER in headers


class ProwlerCSVParser:
    """Parser for Prowler CSV output files (standard and compliance)."""

    def __init__(self):
        self.logger = get_logger(__name__)

    def parse_file(self, file_path: Union[str, Path]) -> List[OCSFFinding]:
        path = Path(file_path)
        self.logger.info(f"Parsing Prowler CSV file: {path}")

        with open(path, "r", encoding="utf-8-sig") as f:
            first_line = f.readline()
            delimiter = _detect_delimiter(first_line)
            f.seek(0)

            reader = csv.DictReader(f, delimiter=delimiter)
            if reader.fieldnames is None:
                raise ValueError(f"CSV file is empty or has no header: {path}")

            headers = set(reader.fieldnames)
            compliance = _is_compliance_format(headers)

            if compliance:
                missing = COMPLIANCE_REQUIRED - headers
                fmt_name = "compliance"
            else:
                missing = STANDARD_REQUIRED - headers
                fmt_name = "standard"

            if missing:
                raise ValueError(
                    f"CSV is missing required Prowler {fmt_name} columns: "
                    f"{', '.join(sorted(missing))}. "
                    f"Found: {', '.join(sorted(headers)[:10])}..."
                )

            self.logger.info(
                f"Detected Prowler {fmt_name} CSV (delimiter='{delimiter}')"
            )

            parse_row = self._parse_compliance_row if compliance else self._parse_standard_row

            findings: List[OCSFFinding] = []
            for i, row in enumerate(reader, start=2):
                try:
                    finding = parse_row(row)
                    if finding is not None:
                        findings.append(finding)
                except Exception as e:
                    self.logger.warning(f"Failed to parse CSV row {i}: {e}")

        self.logger.info(f"Successfully parsed {len(findings)} findings from {path.name}")
        return findings

    # ------------------------------------------------------------------
    # Standard Prowler CSV (42 columns, comma-delimited)
    # ------------------------------------------------------------------

    def _parse_standard_row(self, row: Dict[str, str]) -> Optional[OCSFFinding]:
        status_code = (row.get("STATUS") or "").strip().upper()
        if not status_code:
            return None

        severity_text = (row.get("SEVERITY") or "informational").strip()
        severity_lower = severity_text.lower()
        severity_id = _SEVERITY_TO_ID.get(severity_lower, 1)

        from .utils.config import get_config
        config = get_config()
        severity = config.mapping.severity.get(severity_id, severity_text.capitalize())

        ocsf_status, status_id = _STATUS_TO_OCSF.get(status_code, ("Unknown", 0))

        message = (row.get("STATUS_EXTENDED") or "").strip()
        check_id = (row.get("CHECK_ID") or "").strip()
        check_title = (row.get("CHECK_TITLE") or "").strip()
        description = (row.get("DESCRIPTION") or "").strip()
        finding_uid = (row.get("FINDING_UID") or "").strip()
        risk = (row.get("RISK") or "").strip()
        provider = (row.get("PROVIDER") or "").strip()
        region = (row.get("REGION") or "").strip()
        account_uid = (row.get("ACCOUNT_UID") or "").strip()
        account_name = (row.get("ACCOUNT_NAME") or "").strip()
        resource_uid = (row.get("RESOURCE_UID") or "").strip()
        resource_name = (row.get("RESOURCE_NAME") or "").strip()
        resource_type = (row.get("RESOURCE_TYPE") or "").strip()
        service_name = (row.get("SERVICE_NAME") or "").strip()
        check_type = (row.get("CHECK_TYPE") or "").strip()

        remediation_text = (row.get("REMEDIATION_RECOMMENDATION_TEXT") or "").strip()
        remediation_url = (row.get("REMEDIATION_RECOMMENDATION_URL") or "").strip()
        related_url = (row.get("RELATED_URL") or "").strip()
        additional_urls = (row.get("ADDITIONAL_URLS") or "").strip()

        refs: List[str] = []
        for url in (remediation_url, related_url, additional_urls):
            if url and ("http" in url or "www." in url):
                refs.append(url)

        compliance_raw = (row.get("COMPLIANCE") or "").strip()
        compliance_frameworks: List[str] = []
        if compliance_raw:
            compliance_frameworks = [
                c.strip() for c in compliance_raw.split("|") if c.strip()
            ]

        raw_data = self._build_raw_data(
            row,
            check_id=check_id,
            check_title=check_title,
            description=description,
            finding_uid=finding_uid,
            risk=risk,
            provider=provider,
            region=region,
            account_uid=account_uid,
            account_name=account_name,
            resource_uid=resource_uid,
            resource_name=resource_name,
            resource_type=resource_type,
            remediation_text=remediation_text,
            refs=refs,
            status_code=status_code,
            severity_text=severity_text,
            severity_id=severity_id,
            message=message,
        )

        return OCSFFinding(
            message=message,
            severity_id=severity_id,
            severity=severity,
            status=ocsf_status,
            status_id=status_id,
            status_code=status_code,
            class_name=check_type or None,
            category_name=service_name or None,
            cloud_account_uid=account_uid or None,
            cloud_region=region or None,
            cloud_provider=provider or None,
            resource_name=resource_name or None,
            resource_type=resource_type or None,
            resource_uid=resource_uid or None,
            compliance_frameworks=compliance_frameworks,
            raw_data=raw_data,
        )

    # ------------------------------------------------------------------
    # Prowler compliance CSV (semicolon-delimited, different columns)
    # ------------------------------------------------------------------

    def _parse_compliance_row(self, row: Dict[str, str]) -> Optional[OCSFFinding]:
        status_code = (row.get("STATUS") or "").strip().upper()
        if not status_code:
            return None

        provider = (row.get("PROVIDER") or "").strip()
        region = (row.get("REGION") or "").strip()
        account_uid = (row.get("ACCOUNTID") or "").strip()
        check_id = (row.get("CHECKID") or "").strip()
        resource_uid = (row.get("RESOURCEID") or "").strip()
        resource_name = (row.get("RESOURCENAME") or "").strip()
        message = (row.get("STATUSEXTENDED") or "").strip()
        framework = (row.get("FRAMEWORK") or "").strip()
        req_id = (row.get("REQUIREMENTS_ID") or "").strip()
        req_desc = (row.get("REQUIREMENTS_DESCRIPTION") or "").strip()
        description = (row.get("DESCRIPTION") or "").strip()
        name = (row.get("NAME") or "").strip()

        section = (row.get("REQUIREMENTS_ATTRIBUTES_SECTION") or "").strip()
        profile = (row.get("REQUIREMENTS_ATTRIBUTES_PROFILE") or "").strip()
        rationale = (row.get("REQUIREMENTS_ATTRIBUTES_RATIONALESTATEMENT") or "").strip()
        remediation_text = (row.get("REQUIREMENTS_ATTRIBUTES_REMEDIATIONPROCEDURE") or "").strip()
        references_raw = (row.get("REQUIREMENTS_ATTRIBUTES_REFERENCES") or "").strip()

        check_title = req_desc or name or description
        if req_id and check_title and not check_title.startswith(req_id):
            check_title = f"{req_id}: {check_title}"

        severity_text = self._compliance_severity(profile, section)
        severity_lower = severity_text.lower()
        severity_id = _SEVERITY_TO_ID.get(severity_lower, 3)

        from .utils.config import get_config
        config = get_config()
        severity = config.mapping.severity.get(severity_id, severity_text.capitalize())

        ocsf_status, status_id = _STATUS_TO_OCSF.get(status_code, ("Unknown", 0))

        risk = rationale or ""

        refs: List[str] = []
        if references_raw:
            for token in references_raw.replace(",", " ").split():
                token = token.strip()
                if token and ("http" in token or "www." in token):
                    refs.append(token)

        compliance_frameworks: List[str] = []
        if framework:
            label = framework
            if req_id:
                label = f"{framework}: {req_id}"
            compliance_frameworks.append(label)

        raw_data = self._build_raw_data(
            row,
            check_id=check_id,
            check_title=check_title,
            description=description,
            finding_uid="",
            risk=risk,
            provider=provider,
            region=region,
            account_uid=account_uid,
            account_name="",
            resource_uid=resource_uid,
            resource_name=resource_name,
            resource_type="",
            remediation_text=remediation_text,
            refs=refs,
            status_code=status_code,
            severity_text=severity_text,
            severity_id=severity_id,
            message=message,
        )

        return OCSFFinding(
            message=message,
            severity_id=severity_id,
            severity=severity,
            status=ocsf_status,
            status_id=status_id,
            status_code=status_code,
            class_name=section or None,
            category_name=framework or None,
            cloud_account_uid=account_uid or None,
            cloud_region=region or None,
            cloud_provider=provider or None,
            resource_name=resource_name or None,
            resource_type=None,
            resource_uid=resource_uid or None,
            compliance_frameworks=compliance_frameworks,
            raw_data=raw_data,
        )

    @staticmethod
    def _compliance_severity(profile: str, section: str) -> str:
        """Derive severity from CIS profile level and section context.

        Level 1 = baseline, scored as High (should be fixed).
        Level 2 = defence-in-depth, scored as Medium.
        No profile = Medium default.
        """
        p = profile.strip().lower()
        if "level 1" in p or "l1" in p:
            return "High"
        if "level 2" in p or "l2" in p:
            return "Medium"
        return "Medium"

    # ------------------------------------------------------------------
    # Shared raw_data builder
    # ------------------------------------------------------------------

    @staticmethod
    def _build_raw_data(
        row: Dict[str, str],
        *,
        check_id: str,
        check_title: str,
        description: str,
        finding_uid: str,
        risk: str,
        provider: str,
        region: str,
        account_uid: str,
        account_name: str,
        resource_uid: str,
        resource_name: str,
        resource_type: str,
        remediation_text: str,
        refs: List[str],
        status_code: str,
        severity_text: str,
        severity_id: int,
        message: str,
    ) -> Dict[str, Any]:
        """Build a raw_data dict shaped like OCSF JSON.

        The converter reads fields via _dig(raw, "metadata", "event_code") etc.,
        so we construct exactly the nested structure it expects.
        """
        raw: Dict[str, Any] = {
            "message": message,
            "severity": severity_text,
            "severity_id": severity_id,
            "status_code": status_code,
            "status": _STATUS_TO_OCSF.get(status_code, ("Unknown", 0))[0],
            "status_id": _STATUS_TO_OCSF.get(status_code, ("Unknown", 0))[1],
        }

        if risk:
            raw["risk_details"] = risk

        raw["metadata"] = {
            "event_code": check_id,
            "product": {
                "name": "Prowler",
                "version": (row.get("PROWLER_VERSION") or "").strip(),
            },
        }

        raw["finding_info"] = {}
        if check_title:
            raw["finding_info"]["title"] = check_title
        if description:
            raw["finding_info"]["desc"] = description
        if finding_uid:
            raw["finding_info"]["uid"] = finding_uid

        raw["remediation"] = {}
        if remediation_text:
            raw["remediation"]["desc"] = remediation_text
        if refs:
            raw["remediation"]["references"] = refs

        raw["cloud"] = {
            "provider": provider,
            "region": region,
            "account": {
                "uid": account_uid,
                "name": account_name,
            },
        }

        resource_entry: Dict[str, Any] = {}
        if resource_uid:
            resource_entry["uid"] = resource_uid
        if resource_name:
            resource_entry["name"] = resource_name
        if resource_type:
            resource_entry["type"] = resource_type
        if region:
            resource_entry["region"] = region
        if resource_entry:
            raw["resources"] = [resource_entry]

        return raw
