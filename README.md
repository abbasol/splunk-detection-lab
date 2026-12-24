# Splunk Network Detection Lab

SOC detection engineering lab: Suricata network sensor feeding Splunk Enterprise, with a custom detection rule, SPL-based port scan detection mapped to MITRE ATT&CK (T1046), a scheduled alert, a dashboard, and a full investigation write-up.

## Overview

This lab builds a network-based detection pipeline on an isolated host-only network. An attacker machine runs Nmap scans against a Windows Server 2022 Domain Controller, Suricata captures the traffic, and Splunk ingests, detects, alerts, and visualizes it.

It complements a host-based lab (Sysmon + Elastic) by covering the network side of detection.

## Lab Architecture

| Component | Role |
|---|---|
| Kali Linux (VM) | Attacker (Nmap) and Suricata sensor |
| Windows Server 2022 (VM) | Scan target (Domain Controller, `lab.local`) |
| Suricata 8.0.8 | IDS, writes alerts and flows to `eve.json` |
| Splunk Enterprise 10.x (Docker) | Ingestion, detection, alerting, dashboard |

Data flow:

```
Nmap (Kali) -> eth1 (host-only) -> Windows Server
                    |
              Suricata (sniffs eth1)
                    |
                eve.json
                    |
         Splunk (file monitor, index=suricata)
                    |
          SPL detection -> Alert -> Dashboard
```

## Security Considerations

- Isolated host-only network, no exposure to the internet.
- Splunk Web is bound to `127.0.0.1` only.
- The Splunk receiving port is bound to the host-only interface IP, not `0.0.0.0`.
- Credentials live in `.env` (excluded from git). See `.env.example`.
- The Suricata log directory is mounted into the container read-only.

## Setup Summary

1. Install Suricata, point `af-packet` to the lab interface, run `suricata-update` (ET Open, ~69k rules).
2. Add the custom rule file (`suricata/local.rules`) to `rule-files` in `suricata.yaml`.
3. Start Splunk with Docker Compose (`docker-compose.yml`), mounting `/var/log/suricata` read-only.
4. Create the `suricata` index and a file monitor on `eve.json` with sourcetype `_json`.

## Detections

### 1. Custom Suricata rule (closing a detection gap)

A plain SYN scan of 1000 ports was **not** flagged by the default ET Open rules. The following rule fires when one source sends 20 or more SYN packets within 10 seconds:

```
alert tcp any any -> $HOME_NET any (msg:"LAB Possible TCP SYN Port Scan"; flags:S; detection_filter:track by_src, count 20, seconds 10; classtype:attempted-recon; sid:9000001; rev:1;)
```

### 2. SPL port scan detection (T1046 - Network Service Discovery)

Counts distinct destination ports per source/destination pair per minute, instead of counting alerts:

```
index=suricata event_type=flow
| bin _time span=1m
| stats dc(dest_port) as unique_ports, count as flows by _time, src_ip, dest_ip
| where unique_ports > 20
| sort - unique_ports
```

Result for the test scan: `unique_ports = 1000`, matching exactly the range scanned (`-p 1-1000`).

### 3. Scheduled alert

| Setting | Value |
|---|---|
| Name | `T1046 - Network Port Scan (Suricata)` |
| Schedule | Every 5 minutes (`*/5 * * * *`) |
| Time range | Last 15 minutes |
| Trigger | Number of results > 0 |
| Severity | High |

The alert fired on schedule after the test scan.

## Dashboard

Five panels: Total Alerts, Alerts by Signature, Alerts Over Time, Top Attackers and Targets, Port Scan Detection (T1046).

## Investigation

Scenario: an aggressive Nmap scan (`-sS -A`) against the Domain Controller.

| Time | Event | Interpretation |
|---|---|---|
| 03:08:10 - 03:08:29 | `LAB Possible TCP SYN Port Scan` (2064 alerts) | Port scan, around 100 attempts per second |
| 03:08:20 | Applayer protocol detection anomalies | Nmap probing open services |
| 03:08:20 - 03:08:23 | `ICMPv4 unknown code`, `TCP wscale over maximum` | Malformed packets, consistent with OS fingerprinting |
| 03:09:26 - 03:09:36 | `SMB malformed request dialects` (5) | SMB enumeration |

**Verdict:** true positive, expected (authorized test from the lab attacker machine). Indicators: single source, very high rate, Nmap fingerprinting behavior.

**Recommended actions in a production environment:**
1. Block the source at the firewall.
2. Review the target's authentication logs (Event IDs 4625 and 4624) for attempts against SMB and LDAP.
3. Confirm no successful logon from the source.
4. Identify and isolate the source host.

## Lessons Learned

- Default rules are not enough: a plain SYN scan went undetected until a custom rule was added.
- Alerting on every packet creates alert fatigue (about 2000 alerts for one scan). Counting distinct ports per minute in SPL produces one clear detection.
- Time zones matter: the sensor, the Splunk container, and the analyst can each use a different zone. Align them before correlating.
- Containers need explicit read access to host log files (volume mount and file permissions).

## Limitations

- Lab traffic only, single sensor, no encrypted traffic inspection.
- Detection thresholds are tuned for a lab and would need tuning in production.
- Flow events are written after the connection ends, so the scheduled detection has a delay of several minutes.
- Splunk runs on a Trial license. After it expires, the instance moves to the Free license, which does not support scheduled alerts.

## Screenshots

![Triggered alert](docs/port-scan-alert.png)
![Dashboard](docs/dashboard.png)
![Investigation timeline](docs/investigation-timeline.png)

## Disclaimer

For educational use in an isolated lab environment only. Do not scan networks you do not own or have permission to test.

## Author

Eng. Abbas Omer - [github.com/abbasol](https://github.com/abbasol)
