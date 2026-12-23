# SOC Home Lab with Wazuh

I built this lab to practise what a SOC analyst does day to day: run an attack, see if the SIEM notices, and write a detection when it doesn't. Two of the five attacks here got past Wazuh's default rules, so I wrote rules for those myself.

> **For learning only.** Everything runs on virtual machines on my own laptop, and I only attacked my own VMs. Don't run any of these commands on a system you don't own or have permission to test.

## The lab

Four VMs on VMware Workstation Pro, on a private NAT network (192.168.133.0/24).

| Machine | IP | What it does |
|---|---|---|
| Wazuh server 4.14.11 | 192.168.133.10 | The SIEM. Collects logs and raises alerts. |
| WIN11-01 (Windows 11 Pro) | 192.168.133.20 | Windows target, with the Wazuh agent and Sysmon. |
| cyberhub (Ubuntu Server) | 192.168.133.30 | Linux target, with the Wazuh agent. |
| Kali Linux | 192.168.133.50 | The attacker. |

On Windows I installed Sysmon with the [SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config) and turned on PowerShell script block logging. The Wazuh agent doesn't collect either of those by default, so I added both to its `ossec.conf`:

```xml
<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
```

My first go at this broke the agent. I'd pasted the lines above the `<ossec_config>` tag, and it refused to start until I moved them inside a block.

## The five detections

| # | Attack | What caught it | MITRE ATT&CK |
|---|---|---|---|
| 1 | [SSH brute force](detections/01-ssh-brute-force) | Built-in rule 5763, plus my rule **100100** | T1110 |
| 2 | [Encoded PowerShell](detections/02-encoded-powershell) | Built-in rule 92057 | T1059.001 |
| 3 | [LSASS credential dump](detections/03-lsass-dump) | Default rules missed it. My rule **100200** | T1003.001 |
| 4 | [Rogue local admin](detections/04-rogue-admin) | Built-in rules 60109 and 60154 | T1136.001, T1098 |
| 5 | [Scheduled task persistence](detections/05-scheduled-task) | Default rules missed it. My rule **100300** | T1053.005 |

Each folder has the commands I ran, what Wazuh showed, and screenshots.

![My custom LSASS rule firing in Wazuh](detections/03-lsass-dump/screenshots/custom-rule-100200.png)

## Custom rules

All three are in [`rules/local_rules.xml`](rules/local_rules.xml), and all three are level 12.

| ID | Fires when |
|---|---|
| 100100 | The same IP fails 5 SSH logins within 2 minutes |
| 100200 | A command line has `comsvcs.dll` followed closely by `MiniDump` |
| 100300 | `schtasks` is run with `/create` |

## What I learned

- **The dashboard shows alerts, not every log.** I spent a while searching for events that were never going to appear, because nothing had matched a rule.
- **Get the log sources right first.** Detections 2, 3 and 5 all rely on Sysmon. Without it there was nothing for a rule to match.
- **You don't always need a new rule.** Wazuh already handled encoded PowerShell and the rogue admin well, so I left those alone.
- **One layer isn't enough.** Defender blocked the LSASS dump straight away. Once I switched it off, the SIEM said nothing until I wrote a rule.
- **Rules need tuning.** 100300 fires on every new task made with `schtasks`. That's fine in a lab, but on a real network I'd have to allow-list the normal ones.
