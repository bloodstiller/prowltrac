# Prowltrac

**Prowler to PlexTrac Import Tool**

A comprehensive tool for converting [Prowler](https://prowler.com/) security findings into [PlexTrac](https://plextrac.com/) for vulnerability management and reporting. Supports both fully offline `.ptrac` export and online API import.

## Features

- **Fully Offline PTRAC Conversion**: Convert Prowler output to PlexTrac `.ptrac` files without credentials, API access, or network connectivity
- **Multiple Input Formats**: Accepts Prowler OCSF JSON, standard CSV (42-column, comma-delimited), and compliance CSV (semicolon-delimited) — format and delimiter auto-detected
- **Intelligent Deduplication**: Consolidate findings by security check — a check that fails on 40 resources becomes one finding with 40 affected assets
- **Multiple Grouping Strategies**: Group by check (default), account+check, resource+check, or no grouping
- **Advanced Filtering**: Filter by severity (Critical/High/Medium/Low/Informational), status (FAIL/MANUAL/PASS), and combinations
- **Smart Asset Management**: Automatically creates and maps cloud account assets
- **Clean Data Extraction**: Preserves recommendations, references, remediation commands, and compliance mappings from source data
- **Professional Finding Content**: Titles describe the observed failure, not the expected state; descriptions include expectation, observation, impact, and affected resources
- **Multiple Output Formats**: `.ptrac` (rich per-asset detail), CSV (PlexTrac template format), and online API import
- **Processing Statistics**: Summary of input records, filtered findings, consolidated findings, and unique resources

## Quick Start

### Offline Conversion (Recommended)

Convert Prowler output to a `.ptrac` file for manual PlexTrac import — no credentials or network access required. The input format (JSON, standard CSV, or compliance CSV) is auto-detected:

```bash
# From OCSF JSON
python prowltrac.py \
    --input prowler-output.ocsf.json \
    --output assessment.ptrac

# From standard Prowler CSV
python prowltrac.py \
    --input prowler-output.csv \
    --output assessment.ptrac

# From Prowler compliance CSV (e.g. CIS benchmarks)
python prowltrac.py \
    --input prowler-output-cis_7.0_aws.csv \
    --output compliance.ptrac
```

With severity filtering and processing summary:

```bash
python prowltrac.py \
    --input aws-scan.ocsf.json \
    --output aws-assessment.ptrac \
    --severity critical,high,medium \
    --group-by check \
    --summary
```

Upload the `.ptrac` file into PlexTrac:
- **Existing report**: Findings tab → Add Findings → File Imports → source "PlexTrac" → select the file
- **New report**: Reports → Import Report → choose client → drop the file

### Online API Import

For direct import into a PlexTrac instance with API access:

```bash
python simple_import.py prowler-findings.ocsf.json \
    --client-id 123 \
    --report-name "Security Review" \
    --filter critical-high
```

### Interactive Mode

```bash
python menu_import.py [--debug]
```

## Installation

### Requirements

- Python 3.8+
- No PlexTrac instance required for offline conversion

### Setup

```bash
# Clone the repository
git clone <repository-url>
cd prowltrac

# Install dependencies
pip install -e .

# Optional: install test dependencies
pip install -e ".[test]"
```

For online API import, set PlexTrac credentials:

```bash
export PLEXTRAC_URL="https://yourapp.plextrac.com"
export PLEXTRAC_USERNAME="your-username"
export PLEXTRAC_PASSWORD="your-password"
```

## Offline Converter CLI (`prowltrac.py`)

The offline converter takes Prowler output (OCSF JSON, standard CSV, or compliance CSV), deduplicates and consolidates findings by security check, and generates a valid `.ptrac` file for manual import into PlexTrac.

### Usage

```bash
python prowltrac.py --input <prowler-file> --output <ptrac-file> [options]
```

### Options

| Option | Description |
|--------|-------------|
| `--input`, `-i` | Input Prowler file — OCSF JSON, standard CSV, or compliance CSV (required) |
| `--output`, `-o` | Destination `.ptrac` file (required unless `--dry-run`) |
| `--input-format` | Input format: `auto` (default), `csv`, `json`. Auto-detection uses file extension and content |
| `--severity` | Comma-separated severity filter: `critical,high,medium,low,informational` |
| `--status` | Finding status filter (default: `FAIL`). Comma-separated: `FAIL,MANUAL,PASS` |
| `--group-by` | Grouping strategy: `check` (default), `account-check`, `resource-check`, `none` |
| `--deduplicate` | Enable finding consolidation (default: enabled) |
| `--no-deduplicate` | Disable finding consolidation (equivalent to `--group-by none`) |
| `--report-name` | Custom PlexTrac report name |
| `--client-name` | Client name in the PTRAC file |
| `--plextrac-version` | Target PlexTrac instance version (`X.Y.Z`) for best import compatibility |
| `--summary` | Display processing statistics |
| `--dry-run` | Parse, filter, and consolidate without generating a file |
| `--strict` | Fail on malformed records rather than skipping them (JSON only) |
| `--force` | Overwrite existing output file |
| `--debug` | Enable detailed diagnostic logging |
| `--version`, `-V` | Display version |

### Examples

```bash
# Basic conversion from OCSF JSON — all FAIL findings, grouped by check
python prowltrac.py \
    --input prowler-output.ocsf.json \
    --output assessment.ptrac

# From standard Prowler CSV (format auto-detected)
python prowltrac.py \
    --input prowler-output.csv \
    --output assessment.ptrac

# From Prowler compliance CSV (semicolon-delimited, auto-detected)
python prowltrac.py \
    --input prowler-cis_7.0_aws.csv \
    --output cis-compliance.ptrac \
    --summary

# Explicit format override (useful for non-standard file extensions)
python prowltrac.py \
    --input findings.dat \
    --output assessment.ptrac \
    --input-format csv

# Filter to critical and high severity with processing summary
python prowltrac.py \
    --input aws-scan.ocsf.json \
    --output aws-assessment.ptrac \
    --severity critical,high \
    --summary

# Group by account and check (separate finding per account)
python prowltrac.py \
    --input multi-account-scan.ocsf.json \
    --output per-account.ptrac \
    --group-by account-check

# No consolidation — one finding per record
python prowltrac.py \
    --input scan.ocsf.json \
    --output ungrouped.ptrac \
    --group-by none

# Dry run to preview what would be generated
python prowltrac.py \
    --input scan.ocsf.json \
    --dry-run \
    --severity critical,high,medium \
    --summary

# Set PlexTrac version for best import compatibility
python prowltrac.py \
    --input scan.ocsf.json \
    --output report.ptrac \
    --plextrac-version 2.10.1 \
    --report-name "Q4 Cloud Security Assessment" \
    --client-name "ACME Corp"
```

### Deduplication Behaviour

Prowler may report the same security weakness across multiple AWS accounts, regions, availability zones, and resources. The converter consolidates these into a single PlexTrac finding per security check.

**Example**: Three `s3_bucket_versioning` failures across two accounts and three buckets become ONE PlexTrac finding titled "S3 Bucket Versioning Disabled" with all three resources listed as affected assets.

The deduplication key is `metadata.event_code` (the Prowler check identifier), with documented fallbacks when unavailable. Findings are never grouped by fuzzy title matching or by service name alone.

**Rules**:
- PASS and FAIL observations are never grouped together
- MANUAL checks are kept separate from automated FAIL results
- Each unique affected resource is preserved
- Duplicate resources (same resource reported multiple times for the same check) are listed only once
- Running the same input twice produces the same output (deterministic)

### Grouping Strategies

| Strategy | Description |
|----------|-------------|
| `check` | Same security check across all accounts, regions, and resources (default) |
| `account-check` | Same check within the same cloud account; different accounts get separate findings |
| `resource-check` | Same check on the same resource identity |
| `none` | No consolidation; one finding per OCSF record |

### Processing Summary

With `--summary`, the converter displays statistics:

```
Prowler OCSF Processing Summary
========================================
  Input records:              2,450
  Failed findings:            1,120
  Manual checks:                 15
  Passed (excluded):          1,315
  Filtered findings:            830
  Unique security checks:      145
  Consolidated findings:        145
  Unique affected resources:    690
  Duplicate observations:       140
  Skipped records:                0

  Output: assessment.ptrac
```

### Supported Input Formats

The converter accepts three Prowler output formats:

| Format | Description | Delimiter | Auto-detected by |
|--------|-------------|-----------|------------------|
| **OCSF JSON** | Prowler's JSON-OCSF output | N/A | `.json` / `.ocsf` extension, or content starts with `{` / `[` |
| **Standard CSV** | Prowler's 42-column CSV output | Comma | `.csv` extension with `CHECK_ID`, `SEVERITY`, `STATUS` headers |
| **Compliance CSV** | Prowler's compliance scan output (e.g. CIS benchmarks) | Semicolon | `.csv` extension with `REQUIREMENTS_ID`, `CHECKID`, `STATUS` headers |

For compliance CSVs that lack a `SEVERITY` column, severity is derived from the CIS profile level:
- **Level 1** (baseline controls) → High
- **Level 2** (defence-in-depth) → Medium

### Supported Prowler Versions

Tested with:
- Prowler v3.x (older OCSF format with `unmapped` section)
- Prowler v4.x (OCSF format with `finding_info`, `remediation`)
- Prowler v5.x (current OCSF format, standard CSV, and compliance CSV)

Both `metadata.event_code` and `unmapped.CheckId` are used for check identification, so older and newer Prowler output formats are both handled.

### PlexTrac Import

The `.ptrac` file can be imported into PlexTrac two ways:

1. **Into an existing report**: Findings tab → Add Findings → File Imports → Import source "PlexTrac" → select the file
2. **As a new report**: Reports → Import Report → choose client → drop the file

The file format follows [PlexTrac-Labs' own JSON → .ptrac converter](https://github.com/PlexTrac-Labs/checkmarx-sca-json-to-ptrac-parser). Each finding includes:
- Title, severity, status, description, recommendations, references
- Affected assets with per-resource evidence notes
- CVSS/risk score placeholders
- Tags (`prowler`, `manual-check` where applicable)
- PlexTrac metadata (`flaw_id`, `doc_type`, `doc_version`, `data` array)

### Known Limitations

- The `--plextrac-version` flag improves import compatibility with specific PlexTrac instances. If omitted, a default version (`2.0.0`) is used which works for most instances.
- OCSF records with only the first resource in a multi-resource record are extracted by the parser. Each resource appears as a separate OCSF record in Prowler output, so this is normally not a limitation.
- Very large OCSF files (100k+ records) are processed in memory. For extremely large files, consider splitting the Prowler output first.

---

## Online Import CLI (`simple_import.py`)

### Basic Usage

```bash
python simple_import.py <ocsf-file> [options]
```

### Connection Options

```bash
--url URL                PlexTrac instance URL
--username USERNAME      PlexTrac username  
--password PASSWORD      PlexTrac password
--mfa-token TOKEN        MFA token
--token TOKEN            PlexTrac API bearer token (takes precedence over --username/--password)
```

### Import Options

```bash
--client-id ID           PlexTrac client ID (skip selection)
--report-id ID           PlexTrac report ID (skip selection/creation) 
--report-name NAME       Custom report name for new reports
```

### Filtering Options

```bash
--filter FILTER          Filter findings to import (default: fail)
```

Available filters:
- `all` - Import all findings
- `fail` - Import only FAIL findings (default)
- `critical` - Import only Critical severity
- `critical-high` - Import Critical and High severity  
- `critical-high-medium` - Import Critical, High, and Medium severity
- `fail-critical-high` - Import FAIL findings OR Critical/High severity

### Debug Options

```bash
--debug                  Enable enhanced debug logging for API requests
--show-stats             Show finding statistics before filtering
```

### Examples

```bash
# Interactive selection with failed findings only
python simple_import.py prowler-findings.ocsf.json

# Import critical findings with debug logging
python simple_import.py prowler-findings.ocsf.json --filter critical --debug

# Fully automated import to specific client and report
python simple_import.py prowler-findings.ocsf.json \
  --client-id 456 \
  --report-name "Prowler Security Scan $(date +%Y-%m-%d)" \
  --filter critical-high-medium

# Show stats before importing
python simple_import.py prowler-findings.ocsf.json --show-stats --filter all
```

## Configuration

The tool supports configuration via:

1. **Environment Variables** (highest priority)
2. **Config file** (`config.yaml`)
3. **Interactive prompts** (fallback)

### Environment Variables

```bash
export PLEXTRAC_URL="https://yourapp.plextrac.com"
export PLEXTRAC_USERNAME="your-username" 
export PLEXTRAC_PASSWORD="your-password"
export PLEXTRAC_MFA_TOKEN="123456"          # Optional
export PLEXTRAC_API_TOKEN="your-bearer-token" # Optional - takes precedence over username/password
export LOG_LEVEL="INFO"                      # DEBUG, INFO, WARNING, ERROR
export LOG_FILE="prowltrac.log"             # Log file path
```

> **Bearer token authentication**: if `PLEXTRAC_API_TOKEN` (or `--token`) is set, it is
> used directly and the username/password login step is skipped entirely. PlexTrac
> bearer tokens expire after 15 minutes and, since there are no credentials to silently
> re-authenticate with, an expired token will cause a clear authentication error rather
> than an automatic retry — supply a fresh token if that happens.

### Config File

Create `config.yaml`:

```yaml
plextrac:
  url: "https://yourapp.plextrac.com"
  
logging:
  level: "INFO"
  file: "prowltrac.log"
  
import:
  batch_size: 25
  auto_create_reports: false
```

## Data Mapping

### OCSF to PlexTrac Field Mapping

| OCSF Field | PlexTrac Field | Notes |
|------------|----------------|--------|
| `message` | `title` | Primary finding title |
| `severity_id` | `severity` | 1=Critical, 2=High, 3=Medium, 4=Low, 5=Informational |
| `status_code` | Used for filtering | FAIL/PASS/UNKNOWN |
| `cloud.account.uid` | `affected_assets` | Auto-creates cloud account assets (labeled by `cloud.provider`) |
| `remediation.desc` | `recommendation` | Clean text extraction |
| `references` | `references` | URL extraction and deduplication |

### Asset Management

The tool automatically:
- Identifies unique cloud account UIDs from findings (AWS, Azure, GCP)
- Creates PlexTrac assets for each account, labeled by cloud provider (e.g. "AWS Account", "Azure Subscription", "GCP Project")
- Maps findings to their respective assets
- Handles asset creation failures gracefully

## Offline Export (.ptrac)

If the PlexTrac instance isn't reachable from where you process Prowler output, write a
`.ptrac` file and upload it yourself. No credentials or network access are needed:

```bash
python simple_import.py prowler-output.ocsf.json --filter fail \
  --ptrac findings.ptrac --plextrac-version 2.10.1 \
  --report-name "AWS Review Nov 2026"
```

- `--plextrac-version` (or `PLEXTRAC_APP_VERSION`) is **required**: use the version of the
  instance you'll upload to, shown at the bottom right of the Account Admin page. It's written
  into every finding, and PlexTrac needs it to accept the import.
- `--client-name` sets the client stored in the file (default `Prowler Import`).
- An existing output file is not overwritten unless you pass `--force`.

Upload the file in PlexTrac, either:
- **into an existing report**: Findings tab → Add findings → File Imports → Import source
  "PlexTrac" → select the file, or
- **as a new report**: Reports → Import Report → choose the client → drop the file.

**What gets imported:** only `FAIL` and `MANUAL` results. `PASS` results are never imported,
not even with `--filter all`. `--filter` only narrows `FAIL` results by severity.

**Manual checks:** Prowler reports controls it can't evaluate automatically with status
`MANUAL`. Every one is always imported, whatever the filter. Their titles get the prefix
`MANUAL: ` (e.g. "MANUAL: Ensure security contact details are registered"), and they're
tagged `manual-check`, with a "Manual check" note at the top of the description. Sort or
filter by title or tag in PlexTrac to work through them, updating each status as you verify it.

**Grouping:** offline exports (`.ptrac` and CSV) produce one finding per Prowler check, not one
per resource. A check that fails on 40 buckets becomes a single finding with all 40 FAIL
resources as affected assets; resources that passed are never included. Assets are named by
resource ID (ARN / resource UID), or by cloud account when a result has no resource. The group
takes the most severe severity, and references are merged.

**Titles state the failure, not the control.** A Prowler check title describes the *expected*
state ("Container Registry public network access is disabled"), so it's never used as a FAIL
finding's title. The title comes from Prowler's own FAIL evidence (`STATUSEXTENDED` / OCSF
`message`). Resource, subscription, account and region identifiers are removed, so the failing
resources collapse to one statement of what was observed:

| Prowler check title (expected state) | FAIL evidence | Finding title |
|---|---|---|
| Container Registry public network access is disabled | Container Registry acr1 from subscription Prod allows unrestricted network access. | Container Registry Allows Unrestricted Network Access |
| SQL Server uses CMK for TDE | SQL Server sql-01 from subscription Prod does not use a customer-managed key for TDE. | SQL Server Does Not Use a Customer-Managed Key for TDE |

Nothing is negated or inferred from the check title's wording. If no usable statement can be
derived (for example, empty evidence), the title is `Failed Control: <check title>`, so it
still can't read as if the secure state were met. Manual checks keep `MANUAL: <control to
verify>`.

Each description is laid out as: **Security Control Expects** (check title and description),
**Prowler Observed (FAIL)**, **Why It Matters** (Prowler's risk text), context (provider,
accounts, regions, compliance, check ID) and **Failed Resources**. Each resource's Prowler
evidence is kept verbatim: in its affected-asset notes in `.ptrac`, and in the CSV description
under "Failed resources and Prowler evidence" (capped at 200 entries). The converter doesn't
judge whether a FAIL is a true positive. Each finding is a candidate for manual validation in
PlexTrac.

The file format follows PlexTrac-Labs' own
[JSON → .ptrac converter](https://github.com/PlexTrac-Labs/checkmarx-sca-json-to-ptrac-parser).

### CSV export

You can also write a CSV in PlexTrac's
[Report Findings CSV Template](https://docs.plextrac.com/plextrac-documentation/product-documentation/reports/findings/csv-findings-templates/using-report-findings-csv-template)
format. No version flag is needed:

```bash
python simple_import.py prowler-output.ocsf.json --filter fail --csv findings.csv
```

Upload it in a report: Findings tab → Add Findings → "CSV" → choose the file → Continue →
Upload. `--csv` and `--ptrac` can be combined in a single run.

Columns follow the template order (`title, severity, status, description, recommendations,
references, affected_assets, tags, cvss_temporal, cwe, cve, category`). PlexTrac splits
`references`, `affected_assets` and `tags` on commas, so commas inside a single value are
replaced with spaces. The layout matches PlexTrac's `Finding CSV Template v3.2`: same
header, CRLF line endings, one line per finding (description parts are joined with ` | `). Compared with `.ptrac`, CSV is simpler and doesn't depend on the
instance version. It carries less per-asset detail, though: affected assets are names only,
without the per-resource notes.

## Troubleshooting

### Authentication Issues

```bash
# Enable debug logging to see API calls
python simple_import.py file.json --debug

# Check your credentials
echo $PLEXTRAC_URL
echo $PLEXTRAC_USERNAME
```

### TLS / Connection Errors (self-hosted instances)

Connection and TLS failures are reported separately from token errors. If you get
"TLS handshake ... failed: the server closed the connection":

- Check the URL and port point at the PlexTrac HTTPS listener, and that this machine can reach it
  (`curl -vk https://<host>/api/v2/whoami` should get an HTTP response, even a 401).
- Use the instance's DNS hostname rather than its IP: reverse proxies often drop TLS connections
  that carry no SNI hostname, which is what clients send for raw IPs.

If the certificate is self-signed or issued by an internal CA:

```bash
python simple_import.py file.json --url https://plextrac.internal --ca-bundle internal-ca.pem
python simple_import.py file.json --url https://plextrac.internal --insecure   # skip verification
```

The same settings are available as `PLEXTRAC_CA_BUNDLE` / `PLEXTRAC_VERIFY_SSL=false` or
`plextrac.ca_bundle` / `plextrac.verify_ssl` in `config.yaml`.

### No Findings After Filtering

```bash
# Check what's in your file
python simple_import.py file.json --show-stats --filter all

# Use the menu interface for detailed debugging
python menu_import.py --debug
```

### Import Failures

- Check PlexTrac permissions for your user
- Verify client/report IDs exist
- Review debug logs for API errors
- Ensure findings don't have duplicate titles

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable  
5. Submit a pull request

## Development Notes

⚡ **Rapid Development**: This tool was built in just a few hours with the assistance of [Claude Code](https://claude.ai/code), Anthropic's AI coding assistant. While functional and tested, it may have rough edges or edge cases that need refinement.

🐛 **Found an Issue?** Please file issues on the repository! Given the rapid development timeline, your feedback helps improve the tool for everyone.

## Support

For issues and questions:
- **File issues**: Open an issue on the repository for bugs, feature requests, or improvements
- **Troubleshooting**: Check the troubleshooting section above
- **Debug logging**: Use the `--debug` flag to get detailed API request/response logs
- **Menu debugging**: Use `menu_import.py --debug` for interactive troubleshooting