# Splunk SIEM & Sysmon Threat Detection Lab

An end-to-end Splunk Enterprise home lab built on VirtualBox to practice Windows endpoint telemetry forwarding, attack simulation, SPL detection engineering, and SOC alerting.

<img width="1920" height="1032" alt="Splunk SOC Attack Monitoring Dashboard" src="https://github.com/user-attachments/assets/3d8fd0a6-4948-4082-bac7-978b06252f89" />

*Live Splunk dashboard tracking RDP brute-force trends, top attacker IPs, and suspicious PowerShell executions.*

---

## Architecture

```mermaid
flowchart LR
    A["Kali Linux<br/>(THC-Hydra / Attack Scripts)"] -->|"RDP Brute Force &<br/>Hidden PowerShell"| B["Windows 10 Victim<br/>(Sysmon + Win Event Logs)"]
    B -->|"Splunk Universal Forwarder<br/>TCP Port 9997"| C["Splunk Enterprise<br/>(Ubuntu Server)"]
    C --> D["Custom SPL Rules &<br/>Scheduled Alerts"]
    C --> E["SOC Monitoring<br/>Dashboard"]
```

| Component | Configuration |
| :--- | :--- |
| **SIEM Server** | Splunk Enterprise on Ubuntu Server (receiving on TCP `9997`) |
| **Endpoint & Telemetry** | Windows 10 Enterprise + Sysmon (SwiftOnSecurity config) + Splunk Universal Forwarder |
| **Attack Host** | Kali Linux (`THC-Hydra` + custom simulation scripts) |
| **Network** | Oracle VirtualBox NAT Network (`10.0.2.0/24`) |
| **MITRE ATT&CK Coverage** | `T1110` (Brute Force), `T1059.001` (PowerShell) |

---

## Detection Matrix

| Detection | MITRE ATT&CK | Log Source | Event ID | Artifacts |
| :--- | :---: | :--- | :---: | :--- |
| **RDP Brute Force** | `T1110` | Windows Security | `4625` | [`rdp_brute_force.sh`](scripts/rdp_brute_force.sh) · [`queries.spl`](detections/queries.spl) |
| **Hidden / Bypass PowerShell** | `T1059.001` | Sysmon Operational | `1` | [`malicious_powershell.ps1`](scripts/malicious_powershell.ps1) · [`queries.spl`](detections/queries.spl) |

---

## Setup & Key Troubleshooting

1. **Network:** Put all three VMs on a single VirtualBox NAT network (`10.0.2.0/24`) and disabled the guest firewall on the Windows victim VM so lab attacks and port `9997` log forwarding worked cleanly.
2. **Splunk Enterprise (Ubuntu):** Installed via `.deb`, enabled boot-start, and opened receiving port `9997`.
3. **Windows Endpoint:** Installed Sysmon with the SwiftOnSecurity `sysmonconfig.xml`, enabled RDP, and pointed the Universal Forwarder at the Ubuntu SIEM on port `9997`.

> [!NOTE]
> **Sysmon Forwarding Fix:** The Universal Forwarder UI did not automatically capture the Sysmon channel. I added [`configs/inputs.conf`](configs/inputs.conf) at `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf` to force ingestion:
> ```ini
> [WinEventLog://Microsoft-Windows-Sysmon/Operational]
> disabled = 0
> index = main
> ```

---

## Attack Simulations & SPL Queries

### 1. RDP Brute Force (`T1110`)
Ran a dictionary attack against RDP from Kali Linux ([`scripts/rdp_brute_force.sh`](scripts/rdp_brute_force.sh)), then detected failed logons (`EventCode=4625`) and attached a scheduled Splunk alert:

```splunk
index=main EventCode=4625
| eval Attacker_IP = coalesce(SourceNetworkAddress, IpAddress, Source_Network_Address)
| stats count as "Failed Logins" by Attacker_IP
| sort -"Failed Logins"
```

*Why `coalesce`?* Windows logs use inconsistent IP field names across versions and extractors; `coalesce()` keeps the alert working even if one field name is absent.

### 2. Hidden / Bypass PowerShell Execution (`T1059.001`)
Executed a hidden PowerShell payload simulating a fileless download (`-Exec Bypass -WindowStyle Hidden`, [`scripts/malicious_powershell.ps1`](scripts/malicious_powershell.ps1)) and caught it via Sysmon Process Create (`EventCode=1`):

```splunk
index=main EventCode=1 (_raw="*Bypass*" OR _raw="*Hidden*" OR _raw="*Invoke-WebRequest*")
| stats count as "Suspicious Events" by ComputerName, _raw
| rename ComputerName as "Victim PC", _raw as "Command/Details"
```

*Why `_raw`?* Without a tuned Sysmon Technical Add-on (TA), Splunk didn't reliably extract `CommandLine` as a standalone field. Matching `_raw` directly gave reliable detection coverage in the lab.

---

## Alert & Raw Log Evidence

### Scheduled Brute-Force Alert Configuration
<img width="1920" height="1032" alt="Brute Force Alert Configuration" src="https://github.com/user-attachments/assets/bd1fa45e-0b20-4298-b954-825ce778d920" />

<details>
<summary><strong>View Raw Log Evidence (Event ID 4625 & Sysmon Event ID 1)</strong></summary>

#### Windows Security Event ID 4625 — Failed RDP Logon
<img width="1920" height="1032" alt="Failed Logon Event 4625" src="https://github.com/user-attachments/assets/4595afe6-1611-4a22-8689-a2d72e9f7f37" />

#### Sysmon Event ID 1 — Hidden PowerShell Execution
<img width="1920" height="1032" alt="PowerShell Raw Log Evidence" src="https://github.com/user-attachments/assets/a9c0c5bc-2483-4fc6-a5da-68ec61e780c3" />

</details>

---

## Repository Structure

```text
├── README.md
├── configs/
│   └── inputs.conf                 # Universal Forwarder Sysmon ingestion stanza
├── detections/
│   └── queries.spl                 # Custom SPL queries for brute-force & PowerShell
└── scripts/
    ├── rdp_brute_force.sh          # Kali Linux Hydra RDP attack script
    └── malicious_powershell.ps1    # Encoded / hidden PowerShell test script
```

## Key Takeaways

- **Verify log channels at the source:** Installing Sysmon and the forwarder isn't enough—confirm the `Microsoft-Windows-Sysmon/Operational` stanza is active in `inputs.conf`.
- **Write resilient SPL:** Combining `coalesce()` for inconsistent IP fields and knowing when to fall back to `_raw` avoids silent detection gaps.
- **Next steps:** Add Active Directory telemetry (Kerberoasting / credential dumping) and generate SPL rules automatically from vendor-agnostic Sigma files.
