
import win32evtlog
import xml.etree.ElementTree as ET
import ipaddress
import re

from datetime import datetime, timedelta
from collections import Counter

LOG_NAME = "Microsoft-Windows-Sysmon/Operational"

DNS_LIMIT = 500
NETWORK_LIMIT = 1000
TIME_WINDOW = timedelta(minutes=10)

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def retrieve_events(event_id, limit):

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection,
        f"*[System[(EventID={event_id})]]"
    )

    return win32evtlog.EvtNext(query, limit)


def parse_event(event):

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

    time_element = root.find(
        "./e:System/e:TimeCreated",
        NAMESPACE
    )

    fields["EventTime"] = datetime.fromisoformat(
        time_element.get("SystemTime").replace("Z", "+00:00")
    )

    return fields


def extract_ips(results):

    if not results:
        return set()

    found_ips = set()

    candidates = re.findall(
        r"(?:\d{1,3}\.){3}\d{1,3}",
        results
    )

    for candidate in candidates:

        try:
            ip = ipaddress.ip_address(candidate)

            if ip.version == 4:
                found_ips.add(str(ip))

        except ValueError:
            continue

    return found_ips


def retrieve_records(event_id, limit):

    events = retrieve_events(event_id, limit)

    records = []

    for event in events:

        try:
            records.append(parse_event(event))

        except Exception:
            continue

    return records


def correlate():

    print("\n===== SOC DNS + NETWORK CORRELATOR =====")

    print("\nCollecting DNS events...")
    dns_records = retrieve_records(22, DNS_LIMIT)

    print("Collecting network events...")
    network_records = retrieve_records(3, NETWORK_LIMIT)

    print("\nDNS events retrieved:", len(dns_records))
    print("Network events retrieved:", len(network_records))

    # Index network events by ProcessGuid
    network_index = {}

    for network in network_records:

        guid = network.get("ProcessGuid")

        if not guid:
            continue

        network_index.setdefault(guid, []).append(network)

    matches = []
    unmatched_dns = 0

    for dns in dns_records:

        guid = dns.get("ProcessGuid")

        if not guid:
            continue

        domain = dns.get("QueryName") or "Unknown"
        status = dns.get("QueryStatus") or "Unknown"

        resolved_ips = extract_ips(
            dns.get("QueryResults") or ""
        )

        if not resolved_ips:
            continue

        dns_time = dns["EventTime"]

        candidates = network_index.get(guid, [])

        matched = False

        for network in candidates:

            destination_ip = network.get("DestinationIp")

            if not destination_ip:
                continue

            try:
                destination_ip = str(
                    ipaddress.ip_address(destination_ip)
                )

            except ValueError:
                continue

            if destination_ip not in resolved_ips:
                continue

            network_time = network["EventTime"]

            time_difference = network_time - dns_time

            if (
                timedelta(0)
                <= time_difference
                <= TIME_WINDOW
            ):

                matches.append({
                    "Process": dns.get("Image", "Unknown"),
                    "PID": dns.get("ProcessId", "Unknown"),
                    "ProcessGuid": guid,
                    "Domain": domain,
                    "ResolvedIP": destination_ip,
                    "DNSStatus": status,
                    "DNSTime": dns_time,
                    "NetworkTime": network_time,
                    "Protocol": network.get("Protocol", "Unknown"),
                    "DestinationPort": network.get(
                        "DestinationPort", "Unknown"
                    )
                })

                matched = True

        if not matched:
            unmatched_dns += 1

    print("\n===== CORRELATED ACTIVITY =====")

    for index, record in enumerate(matches[:20], start=1):

        print(f"\nMatch #{index}")

        print("Process:", record["Process"])
        print("PID:", record["PID"])
        print("Domain:", record["Domain"])
        print("Resolved IP:", record["ResolvedIP"])
        print("DNS Status:", record["DNSStatus"])

        print("DNS Time:", record["DNSTime"])
        print("Connection Time:", record["NetworkTime"])

        print("Protocol:", record["Protocol"])
        print("Destination Port:", record["DestinationPort"])

        print("Correlation: SAME PROCESS + IP + TIME WINDOW")

    print("\n===== CORRELATION SUMMARY =====")

    print("DNS records:", len(dns_records))
    print("Network records:", len(network_records))
    print("Correlated records:", len(matches))
    print("DNS records without a matching connection:", unmatched_dns)

    process_counts = Counter(
        record["Process"] for record in matches
    )

    print("\n===== TOP CORRELATED PROCESSES =====")

    for process, count in process_counts.most_common(10):
        print(f"{process}: {count} matches")

    print("\nImportant:")
    print("- Correlation is evidence of an observed DNS-to-connection sequence.")
    print("- It does not prove that the destination is malicious or safe.")
    print("- Missing matches may be caused by limited event samples.")
    print("- Only same ProcessGuid, resolved IP and time window are matched.")

    print("\nCorrelation completed.")


if __name__ == "__main__":
    correlate()
