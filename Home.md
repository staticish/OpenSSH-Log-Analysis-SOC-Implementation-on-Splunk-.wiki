# Technical Report: OpenSSH Log Analysis & SOC Implementation on Splunk 
Prepared by: Ismail Olanrewaju
Date: 27-04-2025 

## 1.0 Executive Summary 
Secure Shell (SSH) is essential for remote administration, but it’s also a common entry point for attackers. SSH services face constant brute‑force attempts, credential stuffing, user enumeration, and automated scanning. If credentials are compromised, attackers can gain full control, move laterally, escalate privileges, and exfiltrate data. This report reviews OpenSSH logs ingested into Splunk Cloud to identify malicious patterns, including repeated failed logins, username probing, and abnormal disconnects suggestive of reconnaissance or automation.

To speed detection and response, we built a dedicated SSH Security Dashboard in Splunk showing failed vs. successful login trends, top source IPs, and targeted users, and we implemented automated alerts for key IoCs (e.g., excessive failures, unusual geolocations). These dashboards and alerts provide the SOC with actionable visibility, shorten response times, and strengthen defenses against SSH‑based threats before they escalate.
 
## 2.0 Data Ingestion and Verification 
### 2.1 File Description 
We analyzed OpenSSH.log collected from production Linux servers. The log records SSH authentication activity in detail, enabling both security and operational insights. Key fields used:

Timestamps: Precisely when each event occurred (build timelines, spot bursts, correlate with other logs).
Usernames: Both valid and invalid accounts (invalid = enumeration; valid failures = brute‑force/credential stuffing).
Source IPs & ports: Trace attack origin, geolocate, enrich with threat intel, and support firewall blocklisting/attribution.
Authentication results: Clear success/failure outcomes (baseline for detecting brute‑force, unauthorized access, account compromise).
Disconnect events: Session terminations—normal use vs. abnormal patterns indicative of scanning/recon.
This granularity made the data ideal for Splunk Cloud analytics, correlation, and threat detection. Using these fields, we built effective detections, dashboards, and alerts aligned to real‑world IoCs.

### 2.2 Upload process

Add Data: In Splunk Cloud, open “Add Data.”
Local file: Choose upload from local storage.
Select file: Pick OpenSSH.log.
Source type: Use default csv to leverage native parsing.
Index: Ingest into a dedicated index (openssh) to isolate events and simplify searches/alert tuning.
 
### 2.3 Verification 
Once uploaded, a verification search was performed to ensure proper indexing and field extraction: 
* source="OpenSSH.csv" 
* host="cyberrhemmy" 
* index="openssh"
* sourcetype="csv" 

The search confirmed that: 

➢	Events were successfully parsed into Splunk with correct timestamps. 

➢	Fields such as src_ip, username, and message type were available for search and visualization. 

➢	No ingestion errors or dropped events were detected. 

This verification step was crucial to ensure data integrity before proceeding with security analysis. 

<img width="620" height="317" alt="image" src="https://github.com/user-attachments/assets/9013fd9b-2c91-4fa3-a394-f6058418f78a" />

  
Figure 1 
## 3.0 Security Objectives 
Given the critical nature of SSH in infrastructure security, the following objectives guided the investigation: 
1.	Detect brute-force attacks by identifying repeated failed login attempts within short timeframes. 
2.	Uncover enumeration attempts aimed at discovering valid usernames. 
3.	Identify malicious source IP addresses and prioritize them for blocking or further investigation. 
4.	Analyze abnormal connection and disconnect patterns to detect reconnaissance activity. 
5.	Design a continuous monitoring system consisting of dashboards and alerts for real-time detection and rapid SOC response. 

## 4.0 Detailed SSH Log Analysis 
### 4.1 Brute-Force and Failed Password Attempts by IP 
Query: 
* source="OpenSSH.csv" index="openssh" "Failed password" 
* | rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}) port" 
* | stats count as attempts by src_ip 
* | sort - attempts 
* | head 10 
 
Insight: 

●	Multiple IPs such as 183.62.140.253 and 119.137.62.142 registered over 20 failed login attempts each in very short time intervals. 

●	The frequency and distribution are consistent with brute-force activity rather than isolated user error. 
  
<img width="620" height="310" alt="image" src="https://github.com/user-attachments/assets/4a1ce04b-aea5-4294-996b-ce6a1cd8c7fe" />

Figure 2
### 4.2 User Enumeration Attempts 
* Query: 
* source="OpenSSH.csv" index="openssh" "Failed password for invalid user" 
* | rex field=_raw "invalid user (?<username>\w+)" 
* | rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})" 
* | stats count as attempts by src_ip, username 
* | sort - attempts 
  
Insight: 

●	Attackers attempted logins with invalid usernames such as root, admin, and ubuntu. 

●	This is indicative of username harvesting attempts that often precede credential stuffing attacks. 

<img width="620" height="310" alt="image" src="https://github.com/user-attachments/assets/697a68ca-51ef-44ca-a8ae-bbce52a47de0" />
  
Figure 3
### 4.3 Valid User Targeting 
* Query: 
* source="OpenSSH.csv" index="openssh" "Failed password" NOT "invalid user" 
* | rex field=_raw "Failed password for (?<username>\w+) from" 
* | rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})" 
* | stats count as attempts by src_ip, username 
* | sort - attempts 
 
Insight: 
Adversaries moved from probing invalid usernames to attempting valid ones, suggesting possession of previously leaked username lists or knowledge of the environment. 
  
<img width="620" height="310" alt="image" src="https://github.com/user-attachments/assets/0fb5865b-a58e-426a-9634-188b03c465e1" />

Figure 4 
 
### 4.4 Disconnect Event Analysis 
Query: 
* source="OpenSSH.csv" index="openssh" "received disconnect" 
* | rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})" 
* | stats count as attempts by src_ip 
* | sort - attempts 
 
Insight: 
A high number of disconnects from 112.95.230.3 were observed, possibly caused by SSH scanners or automated tools terminating connections after fingerprinting the server. 
  
<img width="620" height="310" alt="image" src="https://github.com/user-attachments/assets/005ed55b-eeb5-4455-a0f8-8cc330c315bb" />

Figure 5

Geolocation Heatmap
This query helps identify whether failed login attempts are coming from unexpected geographies (e.g., users normally in US, but repeated failures from Asia or Eastern Europe).
Query
* source="OpenSSH.csv" host="kali" sourcetype="csv" "Failed password"
* | rex field=_raw "from (?<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
* | iplocation src_ip
* | geostats count by Country

### Result & Dashboard
As mentioned earlier, the heatmap shows that the majority of failed SSH login attempts originated from China (75.9%), followed by Mexico (13.5%), with smaller contributions from Vietnam, the United States, and Russia as shown in the image below.

<img width="584" height="220" alt="image" src="https://github.com/user-attachments/assets/3525b05e-5fe2-4edb-8ac8-f499c97fbde1" />

Figure 6

## 5.0 SOC Dashboard Design 
A custom Splunk dashboard was developed to allow SOC analysts to visualize threats in real-time and quickly drill down on suspicious activity. 
### 5.1 Dashboard Overview 
## Title: OpenSSH Security Monitoring Dashboard Panels Included:
### 1.	Failed Login Attempts by IP (Top 10) 
 
○ Visualization: Bar Chart 
 
○ Purpose: Quickly highlight the most aggressive source IPs. 
 
  
### 2.	Invalid User Enumeration Attempts 
 
○	Visualization: Table (src_ip vs username vs count) 
 
○ Purpose: Show which usernames are being probed and from where. 
###  
### 3.	Valid User Targeting Matrix 
 
○ Visualization: Heatmap 
○ Purpose: Correlate which valid users are under attack and from which IPs. 
  
 
### 4.	Disconnect Event Trend 
 
○ Visualization: Timechart 
 
○ Purpose: Spot spikes in disconnects that may indicate scanning. 
 
### 5.	Brute-Force Indicator (Single-Value Panel) 
 
○ Visualization: Dynamic KPI 
 
○ Condition: Turns RED when >5 attempts/min from same IP. 
 
This dashboard consolidates detection logic into a single pane of glass for SOC analysts. 
## 6.0 Automated Alert Creation 
To operationalize the findings, three alerts were created: 
### 6.1 Brute-Force Login Alert 
Query: 
* source="OpenSSH.csv" index="openssh" "Failed password" 
* | rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})" 
* | bin _time span=1m 
* | stats count by _time, src_ip 
* | where count > 5 
 
●	Trigger: More than 5 failed login attempts from the same IP within 1 minute. 
 
●	Action: 
 
○ Send email to SOC mailbox. 
 
○ Optionally call SOAR playbook to block IP at the firewall. 6.2 User Enumeration Alert 
Query: 
* source="OpenSSH.csv" index="openssh" "Failed password for invalid user" 
* | stats count by src_ip 
* | where count > 3 
 
●	Trigger: >3 invalid user attempts from same IP within 5 minutes. 
 
●	Action: Notify SOC and optionally add IP to blocklist. 6.3 Suspicious Disconnect Alert 
Query: 
* source="OpenSSH.csv" index="openssh" "received disconnect" 
* | stats count by src_ip 
* | where count > 10 
 
●	Trigger: >10 disconnects from a single IP within 10 minutes. 
 
●	Action: Investigate for SSH scanning or fingerprinting activity. 
## 7.0 Findings Summary 
●	Brute-Force Behavior: Multiple IPs performing high-volume login attempts. 
 
●	Username Enumeration: Clear probing for privileged accounts like root and admin. 
 
●	Valid User Targeting: Suggests adversaries are escalating from reconnaissance to real attacks. 
 
●	Disconnect Patterns: Possible reconnaissance activity consistent with SSH scanning tools. 
## 8.0 Recommendations 
1.	Harden SSH Configurations: 
 
○ Disable root login. 
 
○ Use key-based authentication where possible. 
 
○ Restrict SSH to specific IP ranges. 
 
2.	Enable MFA: 
 Add MFA for administrative logins to reduce risk from credential theft. 
3.	Implement Automated Blocking: 
 Integrate Fail2Ban or Splunk-to-Firewall automation to block offending IPs. 
4.	Continuous Monitoring: 
 Deploy the proposed dashboard and tune alerts for optimal SOC workflow. 
5.	Threat Intel Enrichment: 
 Enrich alerts with IP reputation feeds to prioritize response to known malicious actors. 
## 9.0 Conclusion 
This project successfully ingested OpenSSH logs into Splunk Cloud, analyzed them for indicators of attack, and established a monitoring framework including dashboards and alerts. With these measures in place, the SOC can detect SSH brute-force attempts, enumeration activity, and suspicious disconnections in near real-time, significantly improving the organization’s defensive posture. 

 

