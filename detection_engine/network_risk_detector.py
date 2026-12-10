
import win32evtlog
import xml.etree.ElementTree as ET

from collections import Counter

LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
MAX_EVENTS = 500

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

COMMON_PORTS = {53, 80, 123, 443}

REVIEW_PATHS = [
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\downloads\\",
    "\\users\\public\\"
]


def retrieve_events():

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection,
        "*[System[(EventID=3)]]"
    )

    return win32evtlog.EvtNext(query, MAX_EVENTS)


def parse_event(event):

    xml_data = win32evtlog.EvtRender(
        event,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)

    fields = {}

    for item in root.findall("./e:EventData/e:Data", NAMESPACE):
        fields[item.get("Name")] = item.text

    return fields


def investigate_connection(fields):

    process = fields.get("Image") or "Unknown"
    process_lower = process.lower()

    protocol = (fields.get("Protocol") or "").lower()

    source_ip = fields.get("SourceIp") or "Unknown"
    destination_ip = fields.get("DestinationIp") or "Unknown"

    try:
        source_port = int(fields.get("SourcePort") or 0)
    except ValueError:
        source_port = 0

    try:
        destination_port = int(fields.get("DestinationPort") or 0)
    except ValueError:
        destination_port = 0

    info = []
    review = []

    # Rule 1: Observed ProtonVPN IKE/IPsec pattern
    if (
        "\\proton\\vpn\\" in process_lower
        and process_lower.endswith("\\protonvpnservice.exe")
        and protocol == "udp"
        and destination_port == 500
        and destination_ip == "146.70.246.98"
    ):
        info.append(
            "Matches observed ProtonVPN UDP/500 IKE pattern."
        )

    # Rule 2: Observed internal ProtonVPN service pattern
    elif (
        "\\proton\\vpn\\" in process_lower
        and process_lower.endswith("\\protonvpnservice.exe")
        and protocol == "tcp"
        and source_ip == "10.2.0.2"
        and destination_ip == "10.2.0.1"
        and destination_port == 65432
    ):
        info.append(
            "Matches observed ProtonVPN internal service pattern."
        )

    # Rule 3: DHCP client request
    if (
        protocol == "udp"
        and source_port == 68
        and destination_port == 67
    ):
        info.append(
            "Matches DHCP client request pattern."
        )

    # Rule 4: mDNS multicast service discovery
    if (
        protocol == "udp"
        and source_ip == "224.0.0.251"
        and source_port == 5353
        and destination_port == 5353
    ):
        info.append(
            "mDNS multicast service discovery observed."
        )

    # Rule 5: LLMNR multicast
    if (
        protocol == "udp"
        and destination_port == 5355
        and destination_ip == "224.0.0.252"
    ):
        review.append(
            "LLMNR multicast observed. Review name-resolution activity."
        )

    # Rule 6: Executable in a user-writable location
    if any(path in process_lower for path in REVIEW_PATHS):

        review.append(
            "Executable running from a user-writable location."
        )

    # Rule 7: Uncommon destination port
    known_vpn_pattern = any(
        "ProtonVPN" in finding
        for finding in info
    )

    known_dhcp_pattern = any(
        "DHCP" in finding
        for finding in info
    )

    known_mdns_pattern = any(
        "mDNS" in finding
        for finding in info
    )

    if (
        destination_port
        and destination_port not in COMMON_PORTS
        and not known_vpn_pattern
        and not known_dhcp_pattern
        and not known_mdns_pattern
        and not (
            protocol == "udp"
            and destination_port == 5355
            and destination_ip == "224.0.0.252"
        )
    ):
        review.append(
            f"Uncommon destination port {destination_port}."
        )

    return info, review


def main():

    events = retrieve_events()

    unique_events = []
    seen = set()

    print("\n===== SOC NETWORK RISK DETECTOR V3 =====")
    print("Events retrieved:", len(events))

    for event in events:

        fields = parse_event(event)

        event_key = (
            fields.get("ProcessGuid"),
            fields.get("UtcTime"),
            fields.get("Protocol"),
            fields.get("SourcePort"),
            fields.get("DestinationIp"),
            fields.get("DestinationPort")
        )

        if event_key in seen:
            continue

        seen.add(event_key)
        unique_events.append(fields)

    print("Unique event records:", len(unique_events))
    print("Duplicate records skipped:", len(events) - len(unique_events))

    info_records = []
    review_records = []

    findings_count = Counter()

    for fields in unique_events:

        info, review = investigate_connection(fields)

        if info:
            info_records.append((fields, info))

        if review:
            review_records.append((fields, review))

            for finding in review:
                findings_count[finding] += 1

    # Display recognized activity
    print("\n===== RECOGNIZED ACTIVITY =====")

    for fields, reasons in info_records[:15]:

        print("\n[INFO]")
        print("Time:", fields.get("UtcTime", "Unknown"))
        print("Process:", fields.get("Image", "Unknown"))
        print("Protocol:", fields.get("Protocol", "Unknown"))

        print(
            "Source:",
            fields.get("SourceIp", "Unknown"),
            ":",
            fields.get("SourcePort", "Unknown")
        )

        print(
            "Destination:",
            fields.get("DestinationIp", "Unknown"),
            ":",
            fields.get("DestinationPort", "Unknown")
        )

        for reason in reasons:
            print("Finding:", reason)

    # Display review findings
    print("\n===== ACTIVITIES REQUIRING REVIEW =====")

    for fields, reasons in review_records[:20]:

        print("\n[REVIEW REQUIRED]")
        print("Time:", fields.get("UtcTime", "Unknown"))
        print("Process:", fields.get("Image", "Unknown"))
        print("PID:", fields.get("ProcessId", "Unknown"))
        print("Protocol:", fields.get("Protocol", "Unknown"))

        print(
            "Source:",
            fields.get("SourceIp", "Unknown"),
            ":",
            fields.get("SourcePort", "Unknown")
        )

        print(
            "Destination:",
            fields.get("DestinationIp", "Unknown"),
            ":",
            fields.get("DestinationPort", "Unknown")
        )

        for reason in reasons:
            print("Reason:", reason)

    # Final summary
    print("\n===== DETECTION SUMMARY =====")

    print("Unique connections analyzed:", len(unique_events))
    print("Recognized activity records:", len(info_records))
    print("Connections requiring review:", len(review_records))

    print("\n===== REVIEW REASON COUNTS =====")

    if findings_count:

        for finding, count in findings_count.most_common():
            print(f"{finding}: {count}")

    else:
        print("No configured review indicators found.")

    print("\nNote:")
    print("- INFO means a recognized pattern, not guaranteed safety.")
    print("- REVIEW REQUIRED does not prove malicious activity.")
    print("- Detection depends on available Sysmon evidence.")

    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()
