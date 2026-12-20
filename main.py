
from data_collector import (
    load_suricata_logs,
    extract_suspicious_ips,
    check_ips_virustotal
)

from analyzer import (
    analyze_suricata_events,
    analyze_virustotal_results,
    correlate_threats
)

from config import VT_API_KEY
from responder import respond_to_threats
from report import generate_reports


def main():

    # Input parameters
    log_path = input("Enter Suricata log file path: ")

    # Load Suricata events
    events = load_suricata_logs(log_path)

    # Analyze Suricata events
    analyzed_suricata = analyze_suricata_events(events)

    # Extract suspicious IP addresses
    suspicious_ips = extract_suspicious_ips(events)

    # Check IP addresses using VirusTotal
    results = check_ips_virustotal(suspicious_ips, VT_API_KEY)

    # Analyze VirusTotal results
    analyzed_virustotal = analyze_virustotal_results(results)

    # Correlate analysis results
    correlated_threats = correlate_threats(
        analyzed_suricata,
        analyzed_virustotal
    )

    # Respond to detected threats
    response_results = respond_to_threats(correlated_threats)

    # Generate JSON report and severity histogram
    print("\n" + "=" * 50)
    print("GENERATING REPORTS")
    print("=" * 50)

    generate_reports(correlated_threats)

    print("\n[INFO] All tasks completed successfully.")


if __name__ == "__main__":
    main()
