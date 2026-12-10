
import win32evtlog
import xml.etree.ElementTree as ET

from collections import Counter

LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
MAX_EVENTS = 500

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

def retrieve_dns_events():

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection,
        "*[System[(EventID=22)]]"
    )

    return win32evtlog.EvtNext(query, MAX_EVENTS)

def parse_dns_event(event):

    xml_data = win32evtlog.EvtRender(
        event,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)

    fields = {}

    for item in root.findall(
        "./e:EventData/e:Data",
        NAMESPACE
    ):
        fields[item.get("Name")] = item.text

    fields["EventTime"] = root.find(
        "./e:System/e:TimeCreated",
        NAMESPACE
    ).get("SystemTime")

    return fields

def analyze_dns():

    events = retrieve_dns_events()

    records = []
    seen = set()

    process_counts = Counter()
    domain_counts = Counter()
    status_counts = Counter()

    print("\n===== SOC DNS ANALYZER =====")
    print("DNS events retrieved:", len(events))

    for event in events:

        fields = parse_dns_event(event)

        event_key = (
            fields.get("ProcessGuid"),
            fields.get("UtcTime"),
            fields.get("QueryName"),
            fields.get("QueryStatus"),
            fields.get("QueryResults")
        )

        if event_key in seen:
            continue

        seen.add(event_key)
        records.append(fields)

        process = fields.get("Image") or "Unknown"
        domain = fields.get("QueryName") or "Unknown"
        status = fields.get("QueryStatus") or "Unknown"

        process_counts[process] += 1
        domain_counts[domain] += 1
        status_counts[status] += 1

    print("Unique DNS events:", len(records))

    print("\n===== LATEST DNS QUERIES =====")

    for index, fields in enumerate(records[:20], start=1):

        print(f"\nDNS Query #{index}")

        print("Time:", fields.get("UtcTime", "Unknown"))
        print("Process:", fields.get("Image", "Unknown"))
        print("PID:", fields.get("ProcessId", "Unknown"))
        print("Domain:", fields.get("QueryName", "Unknown"))
        print("Status:", fields.get("QueryStatus", "Unknown"))

        print(
            "Results:",
            fields.get("QueryResults") or "No result recorded"
        )

    print("\n===== TOP DNS PROCESSES =====")

    for process, count in process_counts.most_common(10):
        print(f"{process}: {count} queries")

    print("\n===== TOP QUERIED DOMAINS =====")

    for domain, count in domain_counts.most_common(15):
        print(f"{domain}: {count} queries")

    print("\n===== DNS STATUS SUMMARY =====")

    for status, count in status_counts.most_common():
        print(f"Status {status}: {count} events")

    print("\n===== ANALYSIS SUMMARY =====")
    print("Unique DNS events analyzed:", len(records))
    print("Unique processes:", len(process_counts))
    print("Unique domains:", len(domain_counts))

    print("\nNote:")
    print("- DNS queries do not prove a network connection occurred.")
    print("- Status 0 generally indicates successful resolution.")
    print("- DNS activity alone does not establish malicious behavior.")

    print("\nDNS analysis completed.")

if __name__ == "__main__":
    analyze_dns()