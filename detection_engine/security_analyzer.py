import win32evtlog
import xml.etree.ElementTree as ET
from collections import Counter

LOG_NAME = "Security"

EVENT_NAMES = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4672: "Special Privileges Assigned"
}

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def analyze_security_logs():

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath,
        "*[System[(EventID=4624 or EventID=4625 or EventID=4672)]]"
    )

    events = win32evtlog.EvtNext(query, 500)

    counts = Counter()

    for event in events:

        xml_data = win32evtlog.EvtRender(
            event,
            win32evtlog.EvtRenderEventXml
        )

        root = ET.fromstring(xml_data)

        event_id = int(root.findtext(
            "./e:System/e:EventID",
            namespaces=NAMESPACE
        ))

        counts[event_id] += 1

    print("\n===== SOC SECURITY ANALYZER =====")

    print("Total Events Analyzed:", len(events))

    for event_id, name in EVENT_NAMES.items():

        print(f"{event_id} - {name}: {counts[event_id]}")

    print("\n===== SECURITY ASSESSMENT =====")

    if counts[4625] == 0:
        print("[NO DATA] No failed logons found in this sample.")

    else:
        print("[INFO] Failed logon events are present.")

    if counts[4672] > 0:
        print("[INFO] Special privilege events recorded.")
        print("These events are not automatically malicious.")

    print("\nAnalysis completed.")


if __name__ == "__main__":
    analyze_security_logs()