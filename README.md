<div align="center">

<img src="images/banner.svg" alt="Wazuh SIEM Detection Lab" width="100%"/>

![Wazuh](https://img.shields.io/badge/Wazuh-4.14-58a6ff?style=for-the-badge&labelColor=0d1117)
![Suricata](https://img.shields.io/badge/Suricata-IDS-d29922?style=for-the-badge&labelColor=0d1117)
![OPNsense](https://img.shields.io/badge/OPNsense-26.7-d29922?style=for-the-badge&labelColor=0d1117)
![Sysmon](https://img.shields.io/badge/Sysmon-SwiftOnSecurity-bc8cff?style=for-the-badge&labelColor=0d1117)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-11_techniques-f85149?style=for-the-badge&labelColor=0d1117)

**[Results](#results-at-a-glance)** · **[Topology](#topology)** · **[Scenarios](#1-ssh-brute-force-against-linux)** · **[Custom rules](#tuning-six-alerts-become-one)** · **[Configs](configs)** · **[Lessons](#lessons-learned)**

</div>

<br/>

A segmented VirtualBox SOC lab. A Kali attacker runs four attacks against Linux and Windows targets, and Wazuh collects **host logs** (agents + Sysmon) and **network alerts** (Suricata on OPNsense) in one place. Each attack is detected, mapped to MITRE ATT&CK and written up as an L1 triage report. One detection needed a **custom decoder and a correlation rule**, both in [`configs/`](configs).

It builds on my [Nmap detection homelab](https://github.com/VEXOREN/homelab-ids-nmap-detection), which set up the OPNsense segmentation and Suricata.

**Skills shown:** SIEM deployment, agent enrollment, Sysmon, log pipelines (syslog to SIEM), custom decoders and detection rules, alert tuning and correlation, Windows event analysis, MITRE ATT&CK mapping, alert triage.

<img src="images/stats.svg" alt="4 attack scenarios, 11 MITRE techniques, 4 custom rules, 6 to 1 alerts per scan" width="100%"/>

---

## Results at a glance

| # | Attack | Seen by | Key alert | Level | MITRE |
|---|---|---|---|---|---|
| 1 | SSH brute force (Hydra) against Linux | Wazuh agent | 40112 failures followed by a success | ![level 12](https://img.shields.io/badge/level-12-f85149?style=flat-square) | T1110.001, T1078 |
| 2 | Backdoor admin account + encoded PowerShell on Windows | Wazuh agent + Sysmon | 60154 user added to Administrators | ![level 12](https://img.shields.io/badge/level-12-f85149?style=flat-square) | T1136.001, T1098, T1059.001, T1027 |
| 3 | Nmap scan of the Linux target | Suricata on OPNsense | 100103 custom correlation rule | ![level 10](https://img.shields.io/badge/level-10-d29922?style=flat-square) | T1046 |
| 4 | SMB password guessing (NetExec) against Windows | Wazuh agent | 60204 multiple logon failures, then 92652 network logon | ![level 10](https://img.shields.io/badge/level-10-d29922?style=flat-square) | T1110.001, T1078.003 |

> [!IMPORTANT]
> Scenarios 3 and 4 show why a SOC needs both layers: the scan was invisible to the host agent, and the SMB attack was invisible to the network IDS.

---

## Topology

<img src="images/topology.svg" alt="Lab topology: attacker, OPNsense, targets and Wazuh" width="100%"/>

| Host | Role | Segment | IP |
|---|---|---|---|
| OPNsense 26.7 | Firewall, router, Suricata IDS | WAN, LAN, TARGET | 10.10.10.1, 10.10.20.1 |
| Kali 2026.2 | Attacker | LAN (`lab-attack`) | 10.10.10.142 |
| Ubuntu 24.04.5 | Wazuh 4.14 all-in-one (manager, indexer, dashboard) | TARGET | 10.10.20.10 |
| Kali 2025.3 | Linux target, Wazuh agent | TARGET | 10.10.20.20 |
| Windows 11 | Windows target, Wazuh agent, Sysmon | TARGET | 10.10.20.30 |
| Metasploitable 2 | Vulnerable target, too old for an agent | TARGET | 10.10.20.126 |

The Wazuh server sits inside the target segment, so agent traffic never crosses the firewall. Every attack does.

### Firewall on TARGET

The target segment is blocked from going anywhere. The Wazuh server gets one exception so it can download packages, but it still cannot reach the attacker segment. Rules are evaluated top down, first match wins.

![OPNsense TARGET rules](images/opnsense-target-rules.png)

| Order | Action | Source | Destination | Why |
|---|---|---|---|---|
| 1 | Pass | 10.10.20.10/32 | ! LAN net | Wazuh server can update, but not reach the attacker |
| 2 | Block | TARGET net | any | Targets stay offline |

---

## 1. SSH brute force against Linux

![level 12](https://img.shields.io/badge/level-12-f85149?style=flat-square) ![T1110.001](https://img.shields.io/badge/T1110.001-Password_Guessing-30363d?style=flat-square) ![agent](https://img.shields.io/badge/seen_by-Wazuh_agent-58a6ff?style=flat-square)

```bash
# on kali-victim
sudo systemctl enable --now ssh

# on the attacker: 15 wrong passwords, then the right one
seq 1 15 | sed 's/^/haslo/' > pass.txt; echo kali >> pass.txt
hydra -l kali -P pass.txt -t 4 ssh://10.10.20.20
```

![SSH brute force in Wazuh](images/ssh-bruteforce.png)

| Rule | Level | Meaning |
|---|---|---|
| 40112 | 12 | Multiple authentication failures followed by a success: the account is likely compromised |
| 5763 | 10 | sshd brute force (8+ failures in a short window) |
| 2502 | 10 | User missed the password more than once |
| 5760 / 5557 | 5 | Single failed login (sshd / PAM) |
| 5715 / 5501 | 3 | Successful login, session opened |

> [!WARNING]
> A first run with only 7 wrong passwords produced failures and a success but **no 5763 and no 40112**: the brute force rule needs 8 failures. A small or slow attack can stay under that threshold.

**Findings**

- The attacker is in `data.srcip` (10.10.10.142). `agent.ip` (10.10.20.20) is the victim that sent the log, an easy field to misread.
- About two seconds passed between the first failure and the success: an automated tool, not a person typing.

**Triage:** true positive, account `kali` compromised from 10.10.10.142. Block the source, reset the password, review the opened session, switch SSH to key-only login.

---

## 2. Backdoor admin account and encoded PowerShell on Windows

![level 12](https://img.shields.io/badge/level-12-f85149?style=flat-square) ![T1136.001](https://img.shields.io/badge/T1136.001-Create_Account-30363d?style=flat-square) ![T1059.001](https://img.shields.io/badge/T1059.001-PowerShell-30363d?style=flat-square) ![sysmon](https://img.shields.io/badge/seen_by-Agent_%2B_Sysmon-bc8cff?style=flat-square)

Simulates an attacker who already has a shell on win-victim and sets up persistence.

```powershell
net user backdoor P@ssw0rd123! /add
Add-LocalGroupMember -SID S-1-5-32-544 -Member backdoor
$cmd = 'whoami; hostname; Get-LocalUser'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $enc
```

> [!TIP]
> The lab VM runs Polish Windows, where the group is called `Administratorzy`, so `net localgroup Administrators` fails with error 1376. The well-known SID `S-1-5-32-544` works in every language, which is why attacker scripts use it.

| Rule | Level | Source event | Meaning |
|---|---|---|---|
| 60154 | 12 | 4732 | Account added to the Administrators group |
| 60109 | 8 | 4720 | New user account created |
| 92057 | | Sysmon 1 | PowerShell started PowerShell with a base64-encoded command |

<img src="images/base64-decode.svg" alt="Decoding the base64 PowerShell command" width="100%"/>

**Findings**

- `subjectUserName` = analyst (who did it), `targetUserName` = backdoor (the new account).
- Sysmon `commandLine` holds `-EncodedCommand dwBoAG8AYQBtAGkA...`, `parentImage` is `powershell.exe`. Decoding it (UTF-16LE) shows local discovery:

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('dwBoAG8AYQBtAGkAOwAgAGgAbwBzAHQAbgBhAG0AZQA7ACAARwBlAHQALQBMAG8AYwBhAGwAVQBzAGUAcgA='))
# whoami; hostname; Get-LocalUser
```

**Triage:** true positive. MITRE T1136.001 Create Local Account, T1098 Account Manipulation, T1059.001 PowerShell, T1027 Obfuscated Files or Information, T1033 / T1087.001 Discovery. Remove the account, reset the analyst credentials, review the process tree, hunt for the same encoded pattern on other hosts.

---

## 3. Network scan: Suricata alerts in Wazuh

![level 10](https://img.shields.io/badge/level-10-d29922?style=flat-square) ![T1046](https://img.shields.io/badge/T1046-Network_Service_Discovery-30363d?style=flat-square) ![suricata](https://img.shields.io/badge/seen_by-Suricata_%E2%86%92_syslog-d29922?style=flat-square)

### Pipeline

1. Suricata on OPNsense (PCAP live IDS mode, ET Open rules, interface TARGET) writes alerts as EVE JSON.
2. OPNsense forwards them as syslog: *Intrusion Detection, Enable eve syslog output* and *System, Logging, Remote* to `10.10.20.10:514/udp`.
3. Wazuh accepts syslog from the firewall only: [`configs/ossec-remote-syslog.xml`](configs/ossec-remote-syslog.xml).

### Why a custom decoder

<img src="images/decoder-pipeline.svg" alt="Suricata log fails the built-in decoders, then passes the custom decoder and rules" width="100%"/>

The messages arrived (checked with `tcpdump`) but raised no alerts. A raw message looks like this:

```
<174>Dec 17 22:35:36 OPNsense.internal suricata[68085]: {"timestamp":"2026-12-17T22:35:36.375005+0000","event_type":"alert","src_ip":"10.10.10.142","dest_ip":"10.10.20.20","alert":{"signature_id":2009582,"signature":"ET SCAN NMAP -sS window 1024",...}}
```

`wazuh-logtest` showed the problem:

```
**Phase 1: Completed pre-decoding.
        program_name: 'suricata'
**Phase 2: Completed decoding.
        No decoder matched.
```

The built-in JSON decoder only takes lines that are pure JSON (as when an agent reads `eve.json` from disk), and the built-in Suricata rules depend on it. So I wrote a decoder that keys on the program name and parses the JSON body ([`configs/local_decoder.xml`](configs/local_decoder.xml)) and my own rules ([`configs/local_rules.xml`](configs/local_rules.xml)). After that:

```
**Phase 2: Completed decoding.
        name: 'opnsense-suricata'
        alert.signature: 'ET SCAN NMAP -sS window 1024'
        src_ip: '10.10.10.142'
**Phase 3: Completed filtering (rules).
        id: '100102'
        mitre.id: '['T1046']'
**Alert to be generated.
```

### The scan

```bash
sudo nmap -sS -sV -T4 10.10.20.20
```

One scan matched six ET SCAN signatures:

![Six alerts before correlation](images/scan-before-correlation.png)

### Tuning: six alerts become one

Six level-10 alerts per scan means 300 alerts a day at 50 scans. The signature rule was lowered and a correlation rule added:

<img src="images/noise-reduction.svg" alt="Correlation rule 100103 turns six scan alerts into one" width="100%"/>

| Rule | Level | Fires on |
|---|---|---|
| 100100 | 0 | Any Suricata event from OPNsense (decoded, not alerted) |
| 100101 | 6 | Any Suricata IDS alert |
| 100102 | 5 | Signature starts with `ET SCAN`, mapped to T1046 |
| 100103 | 10 | 5+ of 100102 from the same `src_ip` within 60 s, then silent for 300 s for that IP |

```xml
<rule id="100103" level="10" frequency="5" timeframe="60" ignore="300">
  <if_matched_sid>100102</if_matched_sid>
  <same_field>src_ip</same_field>
  <description>Port scan from $(src_ip): multiple scan signatures within 60s</description>
  <mitre>
    <id>T1046</id>
  </mitre>
</rule>
```

> [!NOTE]
> `same_field src_ip` is needed because the JSON decoder creates a dynamic field `src_ip`, so the usual `<same_srcip/>` does not apply.

> [!CAUTION]
> My first draft had `frequency="60"` and no `timeframe`: that asks for 60 matches and would never fire. Testing with a real scan caught it.

![One alert after correlation](images/scan-after-correlation.png)

**Findings**

- `-sV` probed for versions, and the signatures show interest in databases (MySQL, MSSQL, Oracle, PostgreSQL) and VNC: services usually targeted with known CVEs and weak passwords.
- The agent on kali-victim logged nothing. A SYN scan never reaches an application, so only the network IDS can see it.

---

## 4. SMB password guessing against Windows

![level 10](https://img.shields.io/badge/level-10-d29922?style=flat-square) ![T1110.001](https://img.shields.io/badge/T1110.001-Password_Guessing-30363d?style=flat-square) ![T1021.002](https://img.shields.io/badge/T1021.002-SMB-30363d?style=flat-square) ![agent](https://img.shields.io/badge/seen_by-Wazuh_agent-58a6ff?style=flat-square)

> [!TIP]
> The plan was RDP brute force, but port 3389 was filtered and nothing listened on it: the VM turned out to be **Windows 11 Home, which has no RDP server**. Checking that the target runs the service at all is the same recon step an attacker takes. The scenario moved to SMB, which produces the same 4625/4624 events.

```bash
nmap -Pn -p 445 10.10.20.30
# 8 wrong passwords and the real one: Windows 11 locks the account after 10 failures
nxc smb 10.10.20.30 -u analyst -p passwords.txt
```

![SMB password guessing in Wazuh](images/smb-password-guessing.png)

| Time | Rule | Level | Event | Meaning |
|---|---|---|---|---|
| 18:06:28 | 67028 | 3 | 4672 | Special privileges assigned: the account is an administrator |
| 18:06:28 | 92652 | 6 | 4624, logon type 3 | Network logon as analyst with NTLM |
| 18:06:26 | 60204 | 10 | 4625 x N | Multiple Windows logon failures |
| 18:06:11 to 18:06:24 | 60122 | 5 | 4625 | Logon failure, one per wrong password |
| 18:06:03 | 92652 | 6 | 4624, logon type 3 | Anonymous logon: NetExec's initial null-session probe |

<img src="images/bruteforce-race.svg" alt="SSH versus SMB brute force timeline, both rules fire on the 8th failure" width="100%"/>

**Findings**

- `logonType` = 3, a network logon (2 is interactive, 10 is RDP). `ipAddress` = 10.10.10.142 on both the failures and the success.
- Suricata raised nothing: to the network this was ordinary SMB. The reverse of Scenario 3.

> [!NOTE]
> **A built-in defense, visible in the data.** NetExec reported "NETBIOS connection timed out" for every wrong password, and the 4625 events are about 2 seconds apart. Windows 11 24H2 delays the reply after each failed SMB login to slow down brute force. The attempts were still checked and logged.

**Triage:** true positive, local admin `analyst` compromised from 10.10.10.142. MITRE T1110.001 Password Guessing, T1078.003 Local Accounts, T1021.002 SMB/Windows Admin Shares. Block the source, reset the password, check what the session touched, keep 445 closed to untrusted networks.

---

## Build notes

<details>
<summary>Wazuh server and agents</summary>

- **Server:** Ubuntu Server 24.04.5 (Wazuh 4.14 supports up to 24.04 for central components), 8 GB RAM, 4 vCPU, 50 GB disk, static IP, no LVM so `/` gets the whole disk. Installed with the official assistant:
  `curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a`
- **Agents:** the target segment has no internet, so each agent (4.14.11, same version as the manager) was installed while the VM was still on NAT, then the NIC was moved to `lab-target` and given a static IP.
- **Sysmon** on win-victim uses the SwiftOnSecurity config; its channel is added to the agent: [`configs/ossec-agent-sysmon.xml`](configs/ossec-agent-sysmon.xml).

</details>

<details>
<summary>Problems hit and how they were fixed</summary>

| Problem | Cause | Fix |
|---|---|---|
| Ubuntu installer could not reach the mirror | TARGET block rule | Installed offline, then a pass rule for 10.10.20.10 only |
| New firewall rule did nothing | It sat below the block rule | Moved above it, first match wins |
| Rule let Wazuh reach only the attacker segment | Invert on `LAN net` was not saved | Re-saved as `! LAN net` |
| Suricata syslog arrived but no alerts | No decoder for syslog-wrapped JSON | Custom decoder and rules |
| RDP port filtered, nothing listening | Windows 11 Home has no RDP server | Same scenario over SMB |
| `net localgroup Administrators` error 1376 | Polish group name | SID `S-1-5-32-544` |
| `watchdog: soft lockup` during install | Host CPU starvation under disk load | Waited, install finished |

</details>

---

## Lessons learned

- **A missing alert is a finding.** Report what the logs show instead of fitting them to the rule you expected.
- **Know the thresholds.** Correlation rules fire at a count, and an attacker can stay under it.
- **Read the right field.** Victim and attacker sit in different fields (`agent.ip` vs `data.srcip`).
- **Host and network logs cover each other's blind spots** (Scenarios 3 and 4).
- **Test every custom rule** with `wazuh-logtest` and a real attack before trusting it.
- **Not every alert near an attack belongs to it.** A Windows Error Reporting summary and a CVE finding in App Installer appeared in the same window. The CVE is a patching task, not an incident.

## Next steps

- Windows 11 Pro target for an RDP scenario (logon type 10)
- More Sysmon detections: LSASS access, scheduled-task persistence
- Wazuh active response that blocks a scanning source on OPNsense
