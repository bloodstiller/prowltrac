#!/usr/bin/env python3
"""
Prowler to PlexTrac PTRAC offline converter.

Converts Prowler output (OCSF JSON, standard CSV, or compliance CSV) into a
PlexTrac-compatible .ptrac file for manual import. Operates entirely offline —
no PlexTrac API access, credentials, or network connectivity required.

Copyright 2025 Prowltrac Contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
"""

import json
import logging
import sys
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

# Ensure the project root is importable
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

__version__ = "2.0.0"

_VALID_SEVERITIES = {"critical", "high", "medium", "low", "informational"}
_VALID_STATUSES = {"fail", "manual", "pass"}
_VALID_STRATEGIES = ("check", "account-check", "resource-check", "none")


def _parse_args(argv: Optional[List[str]] = None):
    import argparse

    parser = argparse.ArgumentParser(
        prog="prowltrac",
        description=(
            "Prowler to PlexTrac PTRAC offline converter.\n\n"
            "Converts Prowler output into a PlexTrac-compatible .ptrac file for\n"
            "manual import. Accepts OCSF JSON, standard Prowler CSV (42-column,\n"
            "comma-delimited), and Prowler compliance CSV (semicolon-delimited).\n"
            "No PlexTrac credentials or network access required."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --input prowler-output.ocsf.json --output assessment.ptrac
  %(prog)s --input prowler-output.csv --output assessment.ptrac
  %(prog)s --input prowler-cis_7.0_aws.csv --output compliance.ptrac --summary
  %(prog)s --input scan.json --output report.ptrac --severity critical,high,medium
  %(prog)s --input scan.json --output report.ptrac --group-by account-check --summary
  %(prog)s --input scan.json --dry-run --summary
        """,
    )

    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Input Prowler file (OCSF JSON, standard CSV, or compliance CSV).",
    )
    parser.add_argument(
        "--output", "-o",
        help="Destination PTRAC file. Required unless --dry-run is used.",
    )
    parser.add_argument(
        "--severity",
        help=(
            "Comma-separated severity filtering. "
            "Example: critical,high,medium,low"
        ),
    )
    parser.add_argument(
        "--status",
        default="FAIL",
        help=(
            "Finding status filtering. Default: FAIL. "
            "Comma-separated values, e.g. FAIL,MANUAL"
        ),
    )
    parser.add_argument(
        "--deduplicate",
        action="store_true",
        default=True,
        help="Enable finding consolidation (enabled by default).",
    )
    parser.add_argument(
        "--no-deduplicate",
        dest="deduplicate",
        action="store_false",
        help="Disable finding consolidation (equivalent to --group-by none).",
    )
    parser.add_argument(
        "--group-by",
        choices=_VALID_STRATEGIES,
        default="check",
        help=(
            "Grouping strategy. "
            "check: group same check across all accounts/regions (default). "
            "account-check: group by check and account. "
            "resource-check: group by check and resource. "
            "none: no consolidation."
        ),
    )
    parser.add_argument(
        "--report-name",
        help="Custom PlexTrac report name.",
    )
    parser.add_argument(
        "--client-name",
        help="Optional client name in the PTRAC file.",
    )
    parser.add_argument(
        "--plextrac-version",
        metavar="X.Y.Z",
        help=(
            "Version of the target PlexTrac instance (Account Admin page, "
            "bottom right). Improves import compatibility. Default: 2.0.0"
        ),
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Display processing statistics.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable detailed diagnostic logging.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Parse, validate, filter, and consolidate findings "
            "without generating a PTRAC file."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail on malformed records rather than skipping them.",
    )
    parser.add_argument(
        "--input-format",
        choices=("auto", "csv", "json"),
        default="auto",
        help=(
            "Input file format. auto: detect from extension and content (default). "
            "csv: Prowler CSV (standard or compliance, delimiter auto-detected). "
            "json: Prowler OCSF JSON."
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing output file.",
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    args = parser.parse_args(argv)

    if not args.dry_run and not args.output:
        parser.error("--output is required unless --dry-run is used.")

    if not args.deduplicate:
        args.group_by = "none"

    return args


def _setup_logging(debug: bool) -> logging.Logger:
    logger = logging.getLogger("prowltrac.cli")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(logging.DEBUG if debug else logging.WARNING)
    fmt = logging.Formatter("%(levelname)s: %(message)s")
    handler.setFormatter(fmt)
    logger.addHandler(handler)
    return logger


def _detect_format(path: Path) -> str:
    """Detect whether the input file is Prowler CSV or OCSF JSON."""
    if path.suffix.lower() == ".csv":
        return "csv"
    if path.suffix.lower() in (".json", ".ocsf"):
        return "json"
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped[0] in ("{", "["):
                return "json"
            return "csv"
    return "json"


def _resolve_output(raw: str, force: bool) -> Path:
    path = Path(raw)
    if path.suffix.lower() != ".ptrac":
        path = path.with_name(path.name + ".ptrac")
    if path.exists() and not force:
        print(f"Error: output file already exists: {path}", file=sys.stderr)
        print("Use --force to overwrite.", file=sys.stderr)
        sys.exit(1)
    parent = path.parent
    if not parent.exists():
        print(f"Error: output directory does not exist: {parent}", file=sys.stderr)
        sys.exit(1)
    if path.resolve() == Path(raw).resolve():
        pass  # same file, that's fine
    return path


def _print_summary(stats: Dict) -> None:
    print()
    print("Prowler OCSF Processing Summary")
    print("=" * 40)
    print(f"  Input records:              {stats['input_records']:>7,}")
    print(f"  Failed findings:            {stats['failed_findings']:>7,}")
    print(f"  Manual checks:              {stats['manual_checks']:>7,}")
    print(f"  Passed (excluded):          {stats['passed_excluded']:>7,}")
    print(f"  Filtered findings:          {stats['filtered_findings']:>7,}")
    print(f"  Unique security checks:     {stats['unique_checks']:>7,}")
    print(f"  Consolidated findings:      {stats['consolidated_findings']:>7,}")
    print(f"  Unique affected resources:  {stats['unique_resources']:>7,}")
    print(f"  Duplicate observations:     {stats['duplicate_observations']:>7,}")
    print(f"  Skipped records:            {stats['skipped_records']:>7,}")
    if stats.get("output_path"):
        print()
        print(f"  Output: {stats['output_path']}")
    print()


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    logger = _setup_logging(args.debug)

    # Validate input
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 1
    if not input_path.is_file():
        print(f"Error: input path is not a file: {input_path}", file=sys.stderr)
        return 1

    # Validate output early
    output_path = None
    if args.output:
        output_path = _resolve_output(args.output, args.force)
        if output_path.resolve() == input_path.resolve():
            print("Error: output file cannot be the same as input file.", file=sys.stderr)
            return 1

    # Parse severity filter
    severity_filter = None
    if args.severity:
        severity_filter = set()
        for s in args.severity.split(","):
            s = s.strip().lower()
            if s not in _VALID_SEVERITIES:
                print(
                    f"Error: unknown severity {s!r}. "
                    f"Valid: {', '.join(sorted(_VALID_SEVERITIES))}",
                    file=sys.stderr,
                )
                return 1
            severity_filter.add(s)

    # Parse status filter
    status_filter = set()
    for s in args.status.split(","):
        s = s.strip().upper()
        if s not in {"FAIL", "MANUAL", "PASS"}:
            print(
                f"Error: unknown status {s!r}. Valid: FAIL, MANUAL, PASS",
                file=sys.stderr,
            )
            return 1
        status_filter.add(s)

    # Detect input format
    from src.converter import (
        prowler_status, is_manual, check_key, group_findings,
        GROUPING_STRATEGIES,
    )
    from src.ptrac import build_ptrac, write_ptrac, validate_doc_version

    input_format = args.input_format
    if input_format == "auto":
        input_format = _detect_format(input_path)

    skipped = 0
    print(f"Parsing: {input_path} (format: {input_format})")

    try:
        if input_format == "csv":
            from src.prowler_csv_parser import ProwlerCSVParser

            csv_parser = ProwlerCSVParser()
            findings = csv_parser.parse_file(str(input_path))
            input_count = len(findings) + 0  # CSV parser already skips bad rows
        else:
            from src.ocsf_parser import OCSFParser

            ocsf_parser = OCSFParser()

            with open(input_path, "r", encoding="utf-8") as f:
                raw_data = json.load(f)

            if isinstance(raw_data, dict):
                raw_records = [raw_data]
            elif isinstance(raw_data, list):
                raw_records = raw_data
            else:
                print("Error: invalid OCSF format: expected object or array.", file=sys.stderr)
                return 1

            input_count = len(raw_records)

            if args.strict:
                findings = ocsf_parser.parse_file(str(input_path))
                skipped = input_count - len(findings)
                if skipped > 0:
                    print(
                        f"Error: {skipped} malformed record(s) in strict mode.",
                        file=sys.stderr,
                    )
                    return 1
            else:
                findings = ocsf_parser.parse_file(str(input_path))
                skipped = input_count - len(findings)
                if skipped > 0:
                    logger.warning(
                        "%d record(s) could not be parsed and were skipped.", skipped
                    )

    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as e:
        print(f"Error: malformed JSON: {e}", file=sys.stderr)
        return 1

    print(f"Parsed {len(findings)} findings from {input_count} records.")

    # Classify by Prowler status
    fail_findings = []
    manual_findings = []
    pass_count = 0
    other_count = 0

    for f in findings:
        status = prowler_status(f)
        if status == "FAIL":
            fail_findings.append(f)
        elif status == "MANUAL":
            manual_findings.append(f)
        elif status == "PASS":
            pass_count += 1
        else:
            other_count += 1

    logger.debug(
        "Classification: %d FAIL, %d MANUAL, %d PASS, %d other",
        len(fail_findings), len(manual_findings), pass_count, other_count,
    )

    # Apply status filter
    filtered = []
    if "FAIL" in status_filter:
        filtered.extend(fail_findings)
    if "MANUAL" in status_filter:
        filtered.extend(manual_findings)
    # MANUAL checks are always included unless explicitly excluded
    if "MANUAL" not in status_filter and "FAIL" in status_filter:
        filtered.extend(manual_findings)

    # Apply severity filter
    if severity_filter:
        filtered = [
            f for f in filtered
            if (f.severity or "").lower() in severity_filter or is_manual(f)
        ]

    if not filtered:
        print("No findings match the specified filters.")
        if args.summary:
            _print_summary({
                "input_records": input_count,
                "failed_findings": len(fail_findings),
                "manual_checks": len(manual_findings),
                "passed_excluded": pass_count,
                "filtered_findings": 0,
                "unique_checks": 0,
                "consolidated_findings": 0,
                "unique_resources": 0,
                "duplicate_observations": 0,
                "skipped_records": skipped,
                "output_path": None,
            })
        return 0

    # Group/deduplicate
    strategy = args.group_by
    groups = group_findings(filtered, strategy=strategy)

    # Compute statistics
    unique_checks = len({check_key(f) for f in filtered})
    all_resource_names = []
    for g in groups:
        all_resource_names.extend(r.name for r in g.resources)
    unique_resources = len(set(all_resource_names))
    duplicate_observations = len(filtered) - len(all_resource_names)
    if duplicate_observations < 0:
        duplicate_observations = 0

    print(
        f"Filtered: {len(filtered)} findings -> "
        f"{len(groups)} consolidated finding(s) "
        f"(strategy: {strategy})"
    )

    if args.summary:
        _print_summary({
            "input_records": input_count,
            "failed_findings": len(fail_findings),
            "manual_checks": len(manual_findings),
            "passed_excluded": pass_count,
            "filtered_findings": len(filtered),
            "unique_checks": unique_checks,
            "consolidated_findings": len(groups),
            "unique_resources": unique_resources,
            "duplicate_observations": duplicate_observations,
            "skipped_records": skipped,
            "output_path": str(output_path) if output_path else None,
        })

    # Dry run stops here
    if args.dry_run:
        print("Dry run complete. No output file generated.")
        return 0

    # Build and write PTRAC
    report_name = args.report_name or f"Prowler Security Assessment {datetime.now():%Y-%m-%d}"
    client_name = args.client_name or "Prowler Import"
    doc_version = args.plextrac_version or os.getenv("PLEXTRAC_APP_VERSION")

    if doc_version and not validate_doc_version(doc_version):
        print(
            f"Error: invalid PlexTrac version {doc_version!r}: expected X.Y.Z",
            file=sys.stderr,
        )
        return 1

    ptrac = build_ptrac(
        filtered,
        report_name=report_name,
        client_name=client_name,
        doc_version=doc_version,
        strategy=strategy,
    )

    write_ptrac(ptrac, output_path)

    print(f"Wrote: {output_path}")
    print(f"  Report:   {report_name}")
    print(f"  Client:   {client_name}")
    print(f"  Findings: {len(ptrac['flaws_array'])}")
    print(f"  Assets:   {len(ptrac['summary']['ReportAssets'])}")
    if doc_version:
        print(f"  PlexTrac: {doc_version}")
    else:
        print(f"  PlexTrac: {ptrac['flaws_array'][0]['doc_version'] if ptrac['flaws_array'] else 'n/a'} (default)")
    print()
    print("Import into PlexTrac:")
    print("  Existing report: Findings > Add Findings > File Imports > source 'PlexTrac'")
    print("  New report:      Reports > Import Report > choose client > drop the file")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
