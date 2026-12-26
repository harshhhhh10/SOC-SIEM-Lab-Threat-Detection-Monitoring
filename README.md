# Splunk SIEM & Sysmon Threat Detection Lab

A home lab built on VirtualBox to practice end-to-end SIEM administration, Windows endpoint telemetry forwarding, and SPL detection engineering. I deployed Splunk Enterprise on Ubuntu, configured a Windows 10 victim host with Sysmon and the Splunk Universal Forwarder, ran RDP brute-force and hidden PowerShell attacks from Kali Linux, and wrote custom SPL alerts and dashboards to catch them.

## Lab Architecture

```text
┌────────────────┐               ┌───────────────────────────┐
│ Attacker       │               │ Victim Machine            │
│ Kali Linux     │ ────────────> │ Windows 10 Enterprise     │
│ (10.0.2.X)     │  RDP Brute    │ Sysmon + Win Event Logs   │
└────────────────┘  PowerShell   └───────────────────────────┘
                                               │
                                               │ Log Forwarding (Port 9997)
                                               ▼
                                 ┌───────────────────────────┐
                                 │ SIEM Server               │
                                 │ Splunk Enterprise (Ubuntu)│
                                 │ (10.0.2.X)                │
                                 └───────────────────────────┘
```

- **SIEM Server:** Splunk Enterprise on Ubuntu Server (receiving on port `9997`)
- **Endpoint & Forwarder:** Windows 10 Enterprise with Sysmon (SwiftOnSecurity config) + Splunk Universal Forwarder
- **Attacker Machine:** Kali Linux (`THC-Hydra`)
- **Network:** VirtualBox NAT Network (`10.0.2.0/24`)

## Setup Notes & Troubleshooting

1. **VirtualBox Network:** Placed all three VMs on a single NAT network (`10.0.2.0/24`) and disabled the guest Windows Firewall on the victim VM so lab traffic and port `9997` forwarding worked without interference.
2. **Splunk Server:** Installed Splunk Enterprise via `.deb` on Ubuntu, enabled boot-start, and opened receiving port `9997`.
3. **Sysmon Ingestion Fix:** The Universal Forwarder UI did not pick up the Sysmon channel automatically. I manually added the following stanza to `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf` to force ingestion:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = main
```

## Attack Simulations & SPL Detections

### 1. RDP Brute Force (`T1110`)
Ran a dictionary attack against RDP on the Windows 10 VM using Hydra from Kali Linux, then queried Windows Event ID `4625` (Failed Logon):

```splunk
index=main EventCode=4625
| eval Attacker_IP = coalesce(SourceNetworkAddress, IpAddress, Source_Network_Address)
| stats count as "Failed Logins" by Attacker_IP
| sort -"Failed Logins"
```

*Why `coalesce`?* Windows logs aren't consistent with IP field names across versions/extractors, so `coalesce` keeps the query from breaking if one field name is missing. Configured a scheduled Splunk alert on this search.

### 2. Hidden / Bypass PowerShell Execution (`T1059.001`)
Executed a hidden PowerShell command simulating a fileless download (`-Exec Bypass -WindowStyle Hidden`), then detected it via Sysmon Event ID `1` (Process Create):

```splunk
index=main EventCode=1 (_raw="*Bypass*" OR _raw="*Hidden*" OR _raw="*Invoke-WebRequest*")
| stats count as "Suspicious Events" by ComputerName, _raw
| rename ComputerName as "Victim PC", _raw as "Command/Details"
```

*Why `_raw`?* Without a tuned Sysmon Technical Add-on (TA), Splunk didn't reliably extract `CommandLine` as a separate field. Matching `_raw` directly worked as a reliable fallback in the lab.

## Evidence

### SOC Monitoring Dashboard
<img width="1920" height="1032" alt="SOC_Dashboard_Attack_Monitoring" src="https://github.com/user-attachments/assets/3d8fd0a6-4948-4082-bac7-978b06252f89" />

### Scheduled Brute-Force Alert
<img width="1920" height="1032" alt="Brute_Force_Alert_Configuration" src="https://github.com/user-attachments/assets/bd1fa45e-0b20-4298-b954-825ce778d920" />

### Raw Log Evidence — Event ID 4625 (RDP Brute Force)
<img width="1920" height="1032" alt="Failed_Logon_Event_4625" src="https://github.com/user-attachments/assets/4595afe6-1611-4a22-8689-a2d72e9f7f37" />

### Raw Log Evidence — Sysmon Event ID 1 (PowerShell)
<img width="1920" height="1032" alt="PowerShell_Raw_Log_Evidence" src="https://github.com/user-attachments/assets/a9c0c5bc-2483-4fc6-a5da-68ec61e780c3" />

## What I Learned

- **Always verify log channels at the source:** Installing Sysmon and the Universal Forwarder isn't enough—you have to verify the `Microsoft-Windows-Sysmon/Operational` stanza is actually configured in `inputs.conf`.
- **Field extraction varies:** Using `coalesce()` for IP fields and knowing when to fall back to `_raw` saves time when TAs aren't perfectly tuned.
- **Next steps:** Add an Active Directory lab for Kerberoasting/credential dumping detections and translate detections from vendor-agnostic Sigma rules into SPL.
