import csv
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
def read_problems_from_csv(input_file):
    """Read Problem IDs and Compartment IDs from the input CSV file."""
    try:
        problems = []
        with open(input_file, mode="r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            if "Problem Name" not in reader.fieldnames or "Problem ID" not in reader.fieldnames or "Compartment ID" not in reader.fieldnames:
                raise ValueError("CSV file must contain 'Problem Name', 'Problem ID', and 'Compartment ID' columns.")
            for row in reader:
                if row.get("Problem Name").strip() == "SCANNED_HOST_VULNERABILITY":
                    problems.append({
                        "problem_id": row["Problem ID"].strip(),
                        "compartment_id": row["Compartment ID"].strip()
                    })
        print(f"📚 Loaded {len(problems)} SCANNED_HOST_VULNERABILITY problems from CSV file.")
        return problems
    except Exception as e:
        print(f"❌ Error reading CSV file: {e}")
        return []

input_file = "cloud_guard_problems_2025-08-20.csv"  # Replace with your input CSV file path
problems = read_problems_from_csv(input_file)

# ---------------------------------------------
# Step 3: Fetch Problem Details and Extract CVE Information
# ---------------------------------------------
def get_problem_details(cloud_guard_client, problem_id):
    """Fetch problem details using the get_problem API."""
    try:
        response = cloud_guard_client.get_problem(problem_id=problem_id)
        problem = response.data
        return problem
    except oci.exceptions.ServiceError as e:
        print(f"⚠️ Error fetching problem details for Problem ID {problem_id}: {e}")
        return None

def extract_cve_data(problem):
    """Extract CVE data from the problem's additional_details."""
    cve_data = []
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

    # Extract CVEs
    def safe_list(val):
        """Convert string representation of list into a Python list."""
        if val and isinstance(val, str):
            return [item.strip().strip("'\"") for item in val.strip("[]").split(",")]
        return []

    critical_cves = safe_list(additional.get("Critical CVEs"))
    high_cves = safe_list(additional.get("High CVEs"))
    medium_cves = safe_list(additional.get("Medium CVEs"))
    low_cves = safe_list(additional.get("Low CVEs"))
    none_cves = safe_list(additional.get("None CVEs"))

    # Append CVEs to the data
    for cve in critical_cves:
        cve_data.append({
            "Compartment ID": compartment_id,
            "Target ID": target_id,
            "Problem ID": problem_id,
            "Scan Result Id": scan_result_id,
            "Resource ID": resource_id,
            "Resource Name": resource_name,
            "Resource Type": resource_type,
            "CVE": cve,
            "Severity": "Critical",
            "Risk Level": risk_level
        })

    for cve in high_cves:
        cve_data.append({
            "Compartment ID": compartment_id,
            "Target ID": target_id,
            "Problem ID": problem_id,
            "Scan Result Id": scan_result_id,
            "Resource ID": resource_id,
            "Resource Name": resource_name,
            "Resource Type": resource_type,
            "CVE": cve,
            "Severity": "High",
            "Risk Level": risk_level
        })

    for cve in medium_cves:
        cve_data.append({
            "Compartment ID": compartment_id,
            "Target ID": target_id,
            "Problem ID": problem_id,
            "Scan Result Id": scan_result_id,
            "Resource ID": resource_id,
            "Resource Name": resource_name,
            "Resource Type": resource_type,
            "CVE": cve,
            "Severity": "Medium",
            "Risk Level": risk_level
        })

    for cve in low_cves:
        cve_data.append({
            "Compartment ID": compartment_id,
            "Target ID": target_id,
            "Problem ID": problem_id,
            "Scan Result Id": scan_result_id,
            "Resource ID": resource_id,
            "Resource Name": resource_name,
            "Resource Type": resource_type,
            "CVE": cve,
            "Severity": "Low",
            "Risk Level": risk_level
        })

    for cve in none_cves:
        cve_data.append({
            "Compartment ID": compartment_id,
            "Target ID": target_id,
            "Problem ID": problem_id,
            "Scan Result Id": scan_result_id,
            "Resource ID": resource_id,
            "Resource Name": resource_name,
            "Resource Type": resource_type,
            "CVE": cve,
            "Severity": "None",
            "Risk Level": risk_level
        })

    return cve_data

# Collect CVE data for all problems
cve_data = []
for problem_info in problems:
    problem_id = problem_info["problem_id"]
    compartment_id = problem_info["compartment_id"]

    print(f"\n📚 Processing Problem ID: {problem_id} | Compartment ID: {compartment_id}")
    problem = get_problem_details(cloud_guard_client, problem_id)
    if not problem:
        continue

    cve_data.extend(extract_cve_data(problem))

# ---------------------------------------------
# Step 4: Fetch Problem Histories and Extract First Detection Dates
# ---------------------------------------------
def get_problem_history(cloud_guard_client, compartment_id, problem_id):
    """Fetch the history of a specific problem."""
    try:
        history = oci.pagination.list_call_get_all_results(
            cloud_guard_client.list_problem_histories,
            compartment_id=compartment_id,
            problem_id=problem_id,
            sort_order="ASC",  # Sort by time_created in ascending order
            sort_by="timeCreated"
        ).data
        return history
    except oci.exceptions.ServiceError as e:
        print(f"⚠️ Error fetching history for Problem ID {problem_id}: {e}")
        return []

def extract_earliest_detection_dates(history, cve_data, problem_time_first_detected):
    """Extract the earliest detection date for each CVE."""
    cve_first_detected = {}  # Dictionary to store the earliest detection date for each CVE

    for event in history:
        delta = event.delta or ""
        if "High CVEs" in delta or "Medium CVEs" in delta or "Critical CVEs" in delta:
            # Extract CVEs from the delta string
            cves_in_event = []
            for severity in ["Critical CVEs", "High CVEs", "Medium CVEs", "Low CVEs", "None CVEs"]:
                if severity in delta:
                    cves_in_event.extend(delta.split(severity)[1].split("\n")[0].strip(" :[]").split(","))

            # Clean up CVEs
            cves_in_event = [cve.strip().strip("'\"") for cve in cves_in_event]

            # Update earliest detection dates
            for cve in cves_in_event:
                if cve:
                    current_date = event.time_created
                    if cve not in cve_first_detected or current_date < cve_first_detected[cve]:
                        cve_first_detected[cve] = current_date

    # Update CVE data with earliest detection dates
    for entry in cve_data:
        cve = entry["CVE"]
        entry["First Detected"] = cve_first_detected.get(cve, problem_time_first_detected)

    return cve_data

# Fetch problem histories and update CVE data with earliest detection dates
for problem_info in problems:
    problem_id = problem_info["problem_id"]
    compartment_id = problem_info["compartment_id"]

    print(f"\n⏳ Retrieving history for Problem ID: {problem_id}")
    history = get_problem_history(cloud_guard_client, compartment_id, problem_id)
    problem = get_problem_details(cloud_guard_client, problem_id)
    if not problem:
        continue

    # Use problem's first detection time as a fallback for first detection
    problem_time_first_detected = problem.time_first_detected.isoformat()

    cve_data = extract_earliest_detection_dates(history, cve_data, problem_time_first_detected)

# ---------------------------------------------
# Step 5: Export Results to CSV
# ---------------------------------------------
def export_to_csv(data, output_file):
    """Export CVE data to a CSV file."""
    if not data:
        print("⚠️ No CVE data to export.")
        return

    try:
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "Compartment ID", "Target ID", "Problem ID", "Scan Result Id", "Resource ID",
                "Resource Name", "Resource Type", "CVE", "Severity", "Risk Level", "First Detected"
            ])
            writer.writeheader()
            writer.writerows(data)
        print(f"✅ Exported CVE data to: {output_file}")
    except Exception as e:
        print(f"❌ Error exporting to CSV: {e}")

output_file = "cloud_guard_cve_report_with_first_detected.csv"
export_to_csv(cve_data, output_file)
