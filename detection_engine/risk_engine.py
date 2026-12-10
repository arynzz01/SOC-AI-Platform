
import win32evtlog
import xml.etree.ElementTree as ET

from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta

LOG_NAME = "Security"
SUMMARY_LIMIT = 500
FAILURE_LIMIT = 1000

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def retrieve_events(query_text, limit):

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath,
        query_text
    )

    return win32evtlog.EvtNext(query, limit)


def parse_event(event):

    xml_data = win32evtlog.EvtRender(
        event,
        win32evtlog.EvtRenderEventXml
    )

    root = ET.fromstring(xml_data)

    event_id = int(root.findtext(
        "./e:System/e:EventID",
        namespaces=NAMESPACE
    ))

    time_element = root.find(
        "./e:System/e:TimeCreated",
        NAMESPACE
    )

    timestamp = datetime.fromisoformat(
        time_element.get("SystemTime").replace("Z", "+00:00")
    )

    fields = {}

    for item in root.findall("./e:EventData/e:Data", NAMESPACE):
        fields[item.get("Name")] = item.text

    return event_id, timestamp, fields


def analyze_risk():

    print("\n===== SOC CONTEXT-AWARE RISK ENGINE V2 =====")

    # Collect general event statistics
    summary_events = retrieve_events(
        "*[System[(EventID=4624 or EventID=4625 or EventID=4672)]]",
        SUMMARY_LIMIT
    )

    counts = Counter()

    for event in summary_events:
        event_id, timestamp, fields = parse_event(event)
        counts[event_id] += 1

    # Collect failed logons separately so they are not missed
    # because successful logons dominate the general event sample.
    failure_events = retrieve_events(
        "*[System[(EventID=4625)]]",
        FAILURE_LIMIT
    )

    now = datetime.now(timezone.utc)
    failures = defaultdict(list)

    recent_failures = 0

    for event in failure_events:

        event_id, timestamp, fields = parse_event(event)

        if now - timestamp > TIME_WINDOW:
            continue

        if timestamp > now:
            continue

        username = fields.get("TargetUserName") or "Unknown"
        source_ip = fields.get("IpAddress") or "Unknown"

        key = (username, source_ip)

        failures[key].append(timestamp)
        recent_failures += 1

    # Calculate highest contextual risk
    high_risk_alerts = []
    highest_score = 0

    for (username, source_ip), timestamps in failures.items():

        timestamps.sort()

        max_attempts = 0
        left = 0

        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
                > TIME_WINDOW
            ):
                left += 1

            max_attempts = max(
                max_attempts,
                right - left + 1
            )

        if max_attempts >= THRESHOLD:

            highest_score = max(highest_score, 80)

            high_risk_alerts.append({
                "username": username,
                "source_ip": source_ip,
                "attempts": max_attempts
            })

    if not high_risk_alerts and recent_failures > 0:
        highest_score = 10

    # Display results
    print("\n===== EVENT SUMMARY =====")
    print("General sample size:", len(summary_events))

    print("4624 Successful Logons:", counts[4624])
    print("4625 Failed Logons:", counts[4625])
    print("4672 Special Privileges:", counts[4672])

    print("\n===== FAILURE INVESTIGATION =====")
    print("Failed events retrieved:", len(failure_events))
    print("Failed events in last 5 minutes:", recent_failures)

    if high_risk_alerts:

        print("\n[HIGH] POSSIBLE BRUTE FORCE PATTERN")

        for alert in high_risk_alerts:
            print("\nUsername:", alert["username"])
            print("Source IP:", alert["source_ip"])
            print("Failed Attempts:", alert["attempts"])
            print("Time Window: 5 minutes")

    elif recent_failures > 0:

        print("\n[LOW] Failed logons detected.")
        print("No matching group reached the brute-force threshold.")

    else:

        print("\n[NO DATA] No recent failed logons found.")

    print("\n===== FINAL RISK ASSESSMENT =====")
    print("Risk Score:", highest_score, "/ 100")

    if highest_score >= 80:
        print("Risk Level: HIGH")
        print("Action: Investigate the authentication pattern.")

    elif highest_score == 10:
        print("Risk Level: LOW")
        print("Action: Review failed authentication events.")

    else:
        print("Risk Level: NO ALERT")
        print("No suspicious failed-login pattern detected in available data.")

    print("\nNote: 4624 and 4672 events are not automatically suspicious.")
    print("This assessment is based on available Windows event samples.")


if __name__ == "__main__":
    analyze_risk()
