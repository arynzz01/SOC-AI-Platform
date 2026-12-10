
import win32evtlog
import xml.etree.ElementTree as ET

from collections import Counter

LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
MAX_EVENTS = 100

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def retrieve_network_events():

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
        "*[System[(EventID=3)]]"
    )

    return win32evtlog.EvtNext(query, MAX_EVENTS)


def parse_network_event(event):

    xml_data = win32evtlog.EvtRender(
        event,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)

    fields = {}

    for item in root.findall("./e:EventData/e:Data", NAMESPACE):
        fields[item.get("Name")] = item.text

    return fields


def analyze_network_activity():

    events = retrieve_network_events()

    process_counts = Counter()
    destination_counts = Counter()

    print("\n===== SOC SYSMON NETWORK ANALYZER =====")
    print("Network events retrieved:", len(events))

    records = []

    for event in events:

        fields = parse_network_event(event)

        process = fields.get("Image", "Unknown")
        destination = fields.get("DestinationIp", "Unknown")

        process_counts[process] += 1
        destination_counts[destination] += 1

        records.append(fields)

    print("\n===== LATEST NETWORK CONNECTIONS =====")

    for index, fields in enumerate(records[:10], start=1):

        print(f"\nConnection #{index}")
        print("Time:", fields.get("UtcTime", "Unknown"))
        print("Process:", fields.get("Image", "Unknown"))
        print("PID:", fields.get("ProcessId", "Unknown"))
        print("User:", fields.get("User", "Unknown"))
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

        print("Initiated:", fields.get("Initiated", "Unknown"))

    print("\n===== TOP NETWORK PROCESSES =====")

    for process, count in process_counts.most_common(10):
        print(f"{process}: {count} connections")

    print("\n===== TOP DESTINATION IPs =====")

    for ip, count in destination_counts.most_common(10):
        print(f"{ip}: {count} connections")

    print("\n===== ANALYSIS SUMMARY =====")
    print("Total connections analyzed:", len(records))
    print("Unique processes:", len(process_counts))
    print("Unique destination IPs:", len(destination_counts))

    print("\nAnalysis completed.")


if __name__ == "__main__":
    analyze_network_activity()
