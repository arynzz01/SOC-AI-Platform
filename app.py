
import streamlit as st
import subprocess
import requests
import sys
import json

from pathlib import Path
from datetime import datetime


# ==========================================
# 1. PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

DETECTION_DIR = BASE_DIR / "detection_engine"
REPORT_DIR = BASE_DIR / "reports"
EVIDENCE_DIR = BASE_DIR / "evidence"

REPORT_DIR.mkdir(exist_ok=True)
EVIDENCE_DIR.mkdir(exist_ok=True)

INCIDENT_FILE = EVIDENCE_DIR / "incidents.json"

OLLAMA_URL = "http://localhost:11434/api/generate"
AI_MODEL = "llama3.2:latest"


# ==========================================
# 2. DETECTION MODULES
# ==========================================

MODULES = {
    "Windows Log Analyzer": "windows_log_analyzer.py",
    "Event Parser": "event_parser.py",
    "Brute Force Detector": "brute_force_detector.py",
    "Security Analyzer": "security_analyzer.py",
    "Risk Engine": "risk_engine.py",
    "Sysmon Network Analyzer": "sysmon_network_analyzer.py",
    "Network Risk Detector": "network_risk_detector.py",
    "DNS Analyzer": "dns_analyzer.py",
    "DNS Network Correlator": "dns_network_correlator.py"
}


# ==========================================
# 3. PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SOC AI Platform",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SOC AI Platform")

st.caption(
    "Local Security Operations Center Investigation Platform"
)


# ==========================================
# 4. SESSION STATE
# ==========================================

if "last_output" not in st.session_state:
    st.session_state.last_output = ""

if "last_module" not in st.session_state:
    st.session_state.last_module = ""

if "ai_answer" not in st.session_state:
    st.session_state.ai_answer = ""


# ==========================================
# 5. HELPER FUNCTIONS
# ==========================================

def load_incidents():

    if not INCIDENT_FILE.exists():
        return []

    try:
        with open(INCIDENT_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)

        return data if isinstance(data, list) else []

    except (json.JSONDecodeError, OSError):
        return []


def save_incidents(incidents):

    with open(INCIDENT_FILE, "w", encoding="utf-8") as file:
        json.dump(
            incidents,
            file,
            indent=4,
            ensure_ascii=False
        )


# ==========================================
# 6. SIDEBAR NAVIGATION
# ==========================================

st.sidebar.title("SOC Navigation")

page = st.sidebar.radio(
    "Select Module",
    [
        "Dashboard",
        "Detection Engine",
        "AI Investigation",
        "Incident Management"
    ]
)


# ==========================================
# 7. DASHBOARD
# ==========================================

if page == "Dashboard":

    st.subheader("Security Operations Overview")

    incidents = load_incidents()

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric(
            "Detection Modules",
            len(MODULES)
        )

    with col2:
        st.metric(
            "Saved Incidents",
            len(incidents)
        )

    with col3:
        st.metric(
            "AI Engine",
            "Local Ollama"
        )

    st.divider()

    st.subheader("Platform Capabilities")

    st.markdown("""
    - Windows Security Event Log Analysis
    - Sysmon Network and DNS Monitoring
    - Brute Force Pattern Detection
    - Context-Aware Risk Assessment
    - DNS and Network Event Correlation
    - AI-Assisted Security Investigation
    - Incident Management
    - Investigation Report Export
    """)

    st.info(
        "This project is a local SOC investigation MVP "
        "designed for learning and portfolio demonstration."
    )


# ==========================================
# 8. DETECTION ENGINE
# ==========================================

elif page == "Detection Engine":

    st.subheader("Security Detection Engine")

    selected_module = st.selectbox(
        "Select Detection Module",
        list(MODULES.keys())
    )

    script_name = MODULES[selected_module]
    script_path = DETECTION_DIR / script_name

    st.write("Selected Script:", script_name)

    if st.button("▶ Run Detection", type="primary"):

        if not script_path.exists():

            st.error(
                f"Detection script not found: {script_path}"
            )

        else:

            try:

                with st.spinner("Running security analysis..."):

                    result = subprocess.run(
                        [
                            sys.executable,
                            str(script_path)
                        ],
                        cwd=str(DETECTION_DIR),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=120
                    )

                output = result.stdout or ""

                if result.stderr:
                    output += "\n\nERROR / STDERR:\n" + result.stderr

                if not output.strip():
                    output = "No output returned by the detection module."

                st.session_state.last_output = output
                st.session_state.last_module = selected_module
                st.session_state.ai_answer = ""

                if result.returncode == 0:
                    st.success("Detection module executed.")
                else:
                    st.warning(
                        f"Script exited with code {result.returncode}."
                    )

            except subprocess.TimeoutExpired:

                st.error(
                    "Detection script timed out after 120 seconds."
                )

            except Exception as e:

                st.error(f"Execution error: {e}")

    if st.session_state.last_output:

        st.divider()

        st.subheader("Detection Results")

        st.text_area(
            "Analyzer Output",
            st.session_state.last_output,
            height=350
        )

        if st.button("💾 Save Investigation Report"):

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            report_path = (
                REPORT_DIR / f"report_{timestamp}.txt"
            )

            with open(
                report_path,
                "w",
                encoding="utf-8"
            ) as file:

                file.write(
                    f"Module: {st.session_state.last_module}\n"
                )

                file.write(
                    f"Generated: {datetime.now()}\n\n"
                )

                file.write(st.session_state.last_output)

            st.success(
                f"Report saved: {report_path.name}"
            )


# ==========================================
# 9. AI INVESTIGATION
# ==========================================

elif page == "AI Investigation":

    st.subheader("AI-Assisted Security Investigation")

    st.write("Local model:", AI_MODEL)

    if not st.session_state.last_output:

        st.warning(
            "Run a detection module first to provide investigation evidence."
        )

    else:

        st.info(
            "AI analysis is based on the output of the selected detection module."
        )

        if st.button(
            "🤖 Investigate with AI",
            type="primary"
        ):

            prompt = f"""
You are a careful SOC Level 1 security analyst.

Analyze only the actual evidence provided by the detection module.

Use this report structure:

1. Observed Activity
   - Describe what the logs actually show.
   - Include relevant event IDs, counts, processes, IPs, and timestamps when available.

2. Findings Requiring Investigation
   - Identify unusual or potentially risky observations.
   - Explain why they deserve attention.
   - Do not call something malicious without supporting evidence.

3. Evidence-Based Assessment
   - Separate confirmed observations from possible explanations.
   - State clearly when evidence is insufficient.
   - Do not invent users, IPs, processes, attacks, or events.

4. Recommended Next Checks
   - Suggest practical checks a SOC L1 analyst can perform.
   - Prioritize checks based on the available evidence.

5. Severity Assessment
   - Give Low, Medium, High, or Undetermined.
   - Explain the reason.
   - Use Undetermined when evidence is insufficient.

STRICT ANALYSIS RULES:

- Event counts alone do not establish suspicious activity.
- A high number of successful logons (Event ID 4624) is not automatically suspicious.
- Event ID 4672 indicates special privileges, not automatically malicious activity.
- Zero failed logons (Event ID 4625) in a sample does not prove that no attack occurred.
- DNS failures or unusual ports are not automatically indicators of compromise.
- Correlation between DNS and network events does not prove malicious activity.
- Never invent missing context or claim that the system is safe.
- Clearly label facts, hypotheses, and unknowns separately.
- If the analyzer output is incomplete, mention the limitation.

ANALYZER:
{st.session_state.last_module}

OUTPUT:
{st.session_state.last_output}
"""

            try:

                with st.spinner(
                    "AI is investigating security evidence..."
                ):

                    response = requests.post(
                        OLLAMA_URL,
                        json={
                            "model": AI_MODEL,
                            "prompt": prompt,
                            "stream": False
                        },
                        timeout=180
                    )

                    response.raise_for_status()

                    answer = response.json().get(
                        "response",
                        "No AI response received."
                    )

                    st.session_state.ai_answer = answer

                    st.success(
                        "AI investigation completed successfully."
                    )

            except requests.exceptions.RequestException as e:

                st.error(f"AI connection error: {e}")

            except Exception as e:

                st.error(f"Unexpected error: {e}")

        if st.session_state.get("ai_answer"):

            st.subheader("AI Investigation Report")

            st.markdown(
                st.session_state.ai_answer
            )


# ==========================================
# 10. INCIDENT MANAGEMENT
# ==========================================

elif page == "Incident Management":

    st.subheader("Incident Management")

    incidents = load_incidents()

    st.write("Create and manage investigation records.")

    with st.form("incident_form"):

        incident_title = st.text_input(
            "Incident Title",
            placeholder="Example: Suspicious Login Investigation"
        )

        severity = st.selectbox(
            "Severity",
            [
                "Low",
                "Medium",
                "High",
                "Critical"
            ]
        )

        submitted = st.form_submit_button(
            "Save Incident"
        )

        if submitted:

            if not incident_title.strip():

                st.warning(
                    "Please enter an incident title."
                )

            else:

                incident = {
                    "id": len(incidents) + 1,
                    "title": incident_title.strip(),
                    "severity": severity,
                    "source": (
                        st.session_state.last_module
                        or "Manual Entry"
                    ),
                    "timestamp": datetime.now().isoformat(
                        timespec="seconds"
                    ),
                    "status": "Open",
                    "evidence": st.session_state.last_output
                }

                incidents.append(incident)

                save_incidents(incidents)

                st.success(
                    "Incident saved successfully."
                )

                st.rerun()

    st.divider()

    st.subheader("Saved Incidents")

    incidents = load_incidents()

    if incidents:

        for incident in reversed(incidents):

            with st.expander(
                f"#{incident.get('id')} - "
                f"{incident.get('title', 'Untitled')}"
            ):

                st.write(
                    "Severity:",
                    incident.get("severity", "Unknown")
                )

                st.write(
                    "Status:",
                    incident.get("status", "Unknown")
                )

                st.write(
                    "Source:",
                    incident.get("source", "Unknown")
                )

                st.write(
                    "Timestamp:",
                    incident.get("timestamp", "Unknown")
                )

                st.text_area(
                    "Evidence",
                    incident.get("evidence", ""),
                    height=150,
                    key=f"evidence_{incident.get('id')}"
                )

    else:

        st.info(
            "No incidents saved yet."
        )
