
import win32evtlog
import xml.etree.ElementTree as ET

LOG_NAME = "Security"

TARGET_EVENTS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4672: "Special Privileges Assigned"
}

NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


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

    computer = root.findtext(
        "./e:System/e:Computer",
        namespaces=NAMESPACE
    )

    time = root.find(
        "./e:System/e:TimeCreated",
        NAMESPACE
    ).get("SystemTime")

    fields = {}

    for item in root.findall("./e:EventData/e:Data", NAMESPACE):
        fields[item.get("Name")] = item.text

    print("\n" + "=" * 50)
    print("Event ID:", event_id)
    print("Event Type:", TARGET_EVENTS[event_id])
    print("Computer:", computer)
    print("Time:", time)

    for name in [
        "TargetUserName",
        "TargetDomainName",
        "LogonType",
        "ProcessName",
        "IpAddress",
        "IpPort",
        "SubjectUserName",
        "PrivilegeList"
    ]:
        if name in fields:
            print(f"{name}: {fields[name]}")


def main():
    query = win32evtlog.EvtQuery(
        LOG_NAME,
        win32evtlog.EvtQueryChannelPath,
        "*[System[(EventID=4624 or EventID=4625 or EventID=4672)]]"
    )

    events = win32evtlog.EvtNext(query, 20)

    print("\n===== SOC MULTI-EVENT ANALYZER =====")

    for event in events:
        parse_event(event)

    print("\nTotal events analyzed:", len(events))


if __name__ == "__main__":
    main()
