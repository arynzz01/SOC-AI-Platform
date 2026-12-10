
import win32evtlog
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from collections import defaultdict

LOG_NAME = "Security"
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def detect_brute_force():
    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath,
        "*[System[(EventID=4625)]]"
    )

    events = win32evtlog.EvtNext(query, 500)

    failures = defaultdict(list)
    now = datetime.now(timezone.utc)

    print("\n===== SOC BRUTE FORCE DETECTOR =====")
    print("Failed login events retrieved:", len(events))

    for event in events:
        xml_data = win32evtlog.EvtRender(
            event,
            win32evtlog.EvtRenderEventXml
        )

        root = ET.fromstring(xml_data)

        event_time = root.find(
            "./e:System/e:TimeCreated",
            NAMESPACE
        ).get("SystemTime")

        timestamp = datetime.fromisoformat(
            event_time.replace("Z", "+00:00")
        )

        if now - timestamp > TIME_WINDOW:
            continue

        fields = {}

        for item in root.findall(
            "./e:EventData/e:Data",
            NAMESPACE
        ):
            fields[item.get("Name")] = item.text

        username = fields.get("TargetUserName", "Unknown")
        source_ip = fields.get("IpAddress", "-")

        key = (username, source_ip)
        failures[key].append(timestamp)

    alerts = 0

    for (username, source_ip), timestamps in failures.items():
        if len(timestamps) >= THRESHOLD:
            alerts += 1
            print("\n[HIGH] POSSIBLE BRUTE FORCE ACTIVITY")
            print("Username:", username)
            print("Source IP:", source_ip)
            print("Failed Attempts:", len(timestamps))
            print("Detection Window: 5 minutes")

    if alerts == 0:
        print("\nNo brute force pattern detected.")
        print("Rule: 5 or more failed logins within 5 minutes.")

    print("\nTotal alerts:", alerts)


if __name__ == "__main__":
    detect_brute_force()
