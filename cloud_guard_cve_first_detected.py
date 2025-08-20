import csv
import json
import re
from typing import Dict, List, Any

import oci


# ---------------------------------------------
# Step 1: Load OCI Configuration
# ---------------------------------------------
try:
    config = oci.config.from_file()  # Loads from ~/.oci/config
    cloud_guard_client = oci.cloud_guard.CloudGuardClient(config)
    print(f"✅ Successfully loaded OCI config for tenant: {config['tenancy']}")
except Exception as e:
    raise Exception(f"❌ Failed to load OCI config: {e}")


# ---------------------------------------------
# Step 2: Read Problem IDs and Compartment IDs from CSV
# ---------------------------------------------
def read_problems_from_csv(input_file: str) -> List[Dict[str, str]]:
    """Read Problem IDs and Compartment IDs from the input CSV file."""
    try:
        problems: List[Dict[str, str]] = []
        with open(input_file, mode="r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            required = {"Problem Name", "Problem ID", "Compartment ID"}
            if not required.issubset(set(reader.fieldnames or [])):
                raise ValueError("CSV file must contain 'Problem Name', 'Problem ID', and 'Compartment ID' columns.")
            for row in reader:
                if (row.get("Problem Name") or "").strip() == "SCANNED_HOST_VULNERABILITY":
                    problems.append({
                        "problem_id": (row.get("Problem ID") or "").strip(),
                        "compartment_id": (row.get("Compartment ID") or "").strip(),
                    })
        print(f"📚 Loaded {len(problems)} SCANNED_HOST_VULNERABILITY problems from CSV file.")
        return problems
    except Exception as e:
        print(f"❌ Error reading CSV file: {e}")
        return []


input_file = "afgoci_cloud_guard_problems_2025-08-20.csv"  # Replace with your input CSV file path
problems = read_problems_from_csv(input_file)


# ---------------------------------------------
# Step 3: Fetch Problem Details and Extract CVE Information
# ---------------------------------------------
def get_problem_details(cloud_guard_client: oci.cloud_guard.CloudGuardClient, problem_id: str):
    """Fetch problem details using the get_problem API."""
    try:
        response = cloud_guard_client.get_problem(problem_id=problem_id)
        return response.data
    except oci.exceptions.ServiceError as e:
        print(f"⚠️ Error fetching problem details for Problem ID {problem_id}: {e}")
        return None


def _safe_list(val: Any) -> List[str]:
    """Convert a list-like string from additional_details into a Python list of strings."""
    if not val:
        return []
    if isinstance(val, list):
        return [str(item).strip().strip("'\"") for item in val]
    if isinstance(val, str):
        # Split by comma but tolerate brackets and quotes
        text = val.strip().strip("[]")
        if not text:
            return []
        return [item.strip().strip("'\"") for item in text.split(",") if item.strip()]
    # Fallback: try to JSON-decode
    try:
        decoded = json.loads(val)
        if isinstance(decoded, list):
            return [str(item).strip().strip("'\"") for item in decoded]
    except Exception:
        pass
    return []


def extract_cve_data(problem) -> List[Dict[str, Any]]:
    """Extract CVE data from the problem's additional_details."""
    cve_data: List[Dict[str, Any]] = []
    additional = problem.additional_details or {}

    # Shared fields
    compartment_id = problem.compartment_id
    target_id = problem.target_id
    problem_id = problem.id
    scan_result_id = additional.get("Scan Result Id")
    resource_id = problem.resource_id
    resource_name = problem.resource_name or "Unknown"
    resource_type = problem.resource_type or "Unknown"
    risk_level = problem.risk_level

    # Extract CVEs by severity
    severity_to_key = {
        "Critical": "Critical CVEs",
        "High": "High CVEs",
        "Medium": "Medium CVEs",
        "Low": "Low CVEs",
        "None": "None CVEs",
    }

    for severity, key in severity_to_key.items():
        for cve in _safe_list(additional.get(key)):
            cve_data.append({
                "Compartment ID": compartment_id,
                "Target ID": target_id,
                "Problem ID": problem_id,
                "Scan Result Id": scan_result_id,
                "Resource ID": resource_id,
                "Resource Name": resource_name,
                "Resource Type": resource_type,
                "CVE": cve,
                "Severity": severity,
                "Risk Level": risk_level,
                # Filled later
                "First Detected": "",
            })

    return cve_data


# Collect CVE data for all problems
cve_data: List[Dict[str, Any]] = []
problem_id_to_indexed_rows: Dict[str, List[int]] = {}

for problem_info in problems:
    pid = problem_info["problem_id"]
    cid = problem_info["compartment_id"]
    if not pid:
        continue

    print(f"\n📚 Processing Problem ID: {pid} | Compartment ID: {cid}")
    problem = get_problem_details(cloud_guard_client, pid)
    if not problem:
        continue

    start_index = len(cve_data)
    rows = extract_cve_data(problem)
    cve_data.extend(rows)
    if rows:
        problem_id_to_indexed_rows.setdefault(pid, []).extend(list(range(start_index, start_index + len(rows))))


# ---------------------------------------------
# Step 4: Fetch Problem Histories and Extract First Detection Dates
# ---------------------------------------------
def get_problem_history(cloud_guard_client: oci.cloud_guard.CloudGuardClient, compartment_id: str, problem_id: str):
    """Fetch the history of a specific problem."""
    try:
        history = oci.pagination.list_call_get_all_results(
            cloud_guard_client.list_problem_histories,
            compartment_id=compartment_id,
            problem_id=problem_id,
            sort_order="ASC",  # earliest first
            sort_by="timeCreated",
        ).data
        return history
    except oci.exceptions.ServiceError as e:
        print(f"⚠️ Error fetching history for Problem ID {problem_id}: {e}")
        return []


CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,7}")


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False)
        except Exception:
            return str(value)
    return str(value)


def extract_earliest_detection_dates_for_problem(
    history: List[Any],
    problem_rows: List[Dict[str, Any]],
) -> None:
    """Update problem_rows in-place with earliest detection dates per CVE based on history.

    Only updates rows passed for the single problem to avoid cross-problem mixing.
    """
    # Scan history in ascending time to capture the first mention of each CVE
    cve_first_detected: Dict[str, str] = {}

    def _parse_cves_from_delta_text(text: str) -> List[str]:
        """Extract CVEs from a Cloud Guard delta string, supporting both free-text regex and bracketed lists per severity."""
        if not text:
            return []
        found = set(CVE_REGEX.findall(text))

        # Additionally, parse lines like: "High CVEs : [CVE-..., CVE-...]"
        for severity_label in ["Critical CVEs", "High CVEs", "Medium CVEs", "Low CVEs", "None CVEs"]:
            if severity_label in text:
                try:
                    after = text.split(severity_label, 1)[1]
                    # get up to end of line
                    first_line = after.split("\n", 1)[0]
                    bracket_content = first_line
                    if "[" in first_line and "]" in first_line:
                        bracket_content = first_line[first_line.index("[") + 1:first_line.index("]")]
                    for raw in bracket_content.split(','):
                        candidate = raw.strip().strip("'\" ")
                        if candidate and candidate.upper().startswith("CVE-"):
                            found.add(candidate.upper())
                except Exception:
                    # best-effort parser; ignore
                    pass
        return list(found)

    for event in history:
        # Gather all textual fields that may contain CVEs
        delta_text = _to_text(getattr(event, "delta", None))
        details_text = _to_text(getattr(event, "additional_details", None))
        explanation_text = _to_text(getattr(event, "explanation", None))
        combined_text = f"{delta_text}\n{details_text}\n{explanation_text}"

        matches = set([m.upper() for m in _parse_cves_from_delta_text(combined_text)])

        for cve in matches:
            if cve not in cve_first_detected:
                # event.time_created is a datetime; store ISO for output
                try:
                    cve_first_detected[cve] = event.time_created.isoformat()
                except Exception:
                    cve_first_detected[cve] = str(event.time_created)

    # Update rows in place, default to "Not found" when we never saw a CVE in history
    # Minimal debug: count how many CVEs we matched for this problem
    print(f"   ↳ Matched first-detected for {len(cve_first_detected)} CVE(s) in history")

    for row in problem_rows:
        cve = (row.get("CVE") or "").upper()
        row["First Detected"] = cve_first_detected.get(cve, "Not found")


# Fetch problem histories and update CVE data with earliest detection dates
for problem_info in problems:
    problem_id = problem_info["problem_id"]
    compartment_id = problem_info["compartment_id"]
    if not problem_id:
        continue

    if problem_id not in problem_id_to_indexed_rows:
        # No CVEs extracted for this problem; skip
        continue

    print(f"\n⏳ Retrieving history for Problem ID: {problem_id}")
    history = get_problem_history(cloud_guard_client, compartment_id, problem_id)

    # Rows belonging to this problem only
    row_indexes = problem_id_to_indexed_rows[problem_id]
    rows_for_problem = [cve_data[i] for i in row_indexes]
    extract_earliest_detection_dates_for_problem(history, rows_for_problem)

    # Write back updated rows
    for idx, updated in zip(row_indexes, rows_for_problem):
        cve_data[idx] = updated


# ---------------------------------------------
# Step 5: Export Results to CSV
# ---------------------------------------------
def export_to_csv(data: List[Dict[str, Any]], output_file: str) -> None:
    """Export CVE data to a CSV file."""
    if not data:
        print("⚠️ No CVE data to export.")
        return

    try:
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "Compartment ID",
                "Target ID",
                "Problem ID",
                "Scan Result Id",
                "Resource ID",
                "Resource Name",
                "Resource Type",
                "CVE",
                "Severity",
                "Risk Level",
                "First Detected",
            ])
            writer.writeheader()
            writer.writerows(data)
        print(f"✅ Exported CVE data to: {output_file}")
    except Exception as e:
        print(f"❌ Error exporting to CSV: {e}")


output_file = "cloud_guard_cve_report_with_first_detected.csv"
export_to_csv(cve_data, output_file)

