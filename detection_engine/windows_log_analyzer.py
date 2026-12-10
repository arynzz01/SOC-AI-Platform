
import win32evtlog

# Windows Security Event Log
LOG_NAME = "Security"

# Events we want to investigate
TARGET_EVENTS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4672: "Special Privileges Assigned"
}


def read_security_events():
    try:
        handle = win32evtlog.OpenEventLog(None, LOG_NAME)

        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ
            | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )

        print("\n===== SOC SECURITY LOG ANALYZER =====\n")

        total = 0

        while total < 100:
            events = win32evtlog.ReadEventLog(handle, flags, 0)

            if not events:
                break

            for event in events:
                if event.EventID in TARGET_EVENTS:
                    print("Event ID:", event.EventID)
                    print("Event Type:", TARGET_EVENTS[event.EventID])
                    print("Source:", event.SourceName)
                    print("Time:", event.TimeGenerated)
                    print("Event Data:", event.StringInserts)
                    print("-" * 45)

                    total += 1

                    if total >= 100:
                        break

        win32evtlog.CloseEventLog(handle)

        print(f"\nTotal matching events: {total}")

    except Exception as error:
        print("Error:", error)


if __name__ == "__main__":
    read_security_events()
