\# SOC AI Platform



A local SOC investigation and security monitoring application built using Python, Streamlit, Windows Event Logs, Sysmon, and Ollama.



\## Features
## Application Screenshots

![SOC AI Platform Screenshot 1](img1.png)

![SOC AI Platform Screenshot 2](img2.png)



\- Windows Security Event Log analysis

\- Successful and failed logon monitoring

\- Brute-force detection rules

\- Context-aware risk assessment

\- Sysmon network connection analysis

\- DNS query analysis

\- DNS-to-network correlation using ProcessGuid, resolved IP, and timestamps

\- AI-assisted investigation using Llama 3.2

\- Incident creation and local evidence storage

\- Investigation report export



\## Technology Stack



\- Python 3.11

\- Streamlit

\- Windows Event Log API (pywin32)

\- Sysmon

\- XML parsing

\- Ollama

\- Llama 3.2

\- Requests



\## Architecture



Windows Security Logs / Sysmon  

↓  

Python Detection Modules  

↓  

Risk Analysis and DNS-Network Correlation  

↓  

Streamlit Dashboard  

↓  

Ollama AI Investigation  

↓  

Incident Records and Reports



\## Run Locally



Install the required dependencies:



```bash

pip install streamlit requests pywin32

```



Install and start Ollama, then pull the model:



```bash

ollama pull llama3.2

```



Run the application from the project root:



```bash

streamlit run app.py

```



For Windows Security Log access, launch the terminal with Administrator privileges.



\## Project Structure



```text

SOC\_AI\_Platform/

├── app.py

├── README.md

├── detection\_engine/

│   ├── windows\_log\_analyzer.py

│   ├── event\_parser.py

│   ├── security\_analyzer.py

│   ├── brute\_force\_detector.py

│   ├── risk\_engine.py

│   ├── sysmon\_network\_analyzer.py

│   ├── network\_risk\_detector.py

│   ├── dns\_analyzer.py

│   └── dns\_network\_correlator.py

├── ai\_engine/

├── dashboard/

├── config/

├── evidence/

├── logs/

└── reports/

```



\## Limitations



\- This is an independent learning and portfolio project, not an enterprise SIEM replacement.

\- Detection quality depends on available Windows and Sysmon telemetry.

\- AI-generated investigation findings require human validation.

\- A detected pattern or correlation does not independently prove malicious activity.

\- Local deployment is intended for controlled testing and investigation.



\## Project Status



Functional local MVP with tested log analysis, detection modules, AI-assisted investigation, dashboard integration, and incident storage.



\## Author



Developed as a hands-on cybersecurity and SOC Analyst learning project.

