# 5. Scheduled task persistence

**MITRE ATT&CK:** T1053.005 (Scheduled Task)
**Target:** WIN11-01
**Caught by:** my rule 100300 (level 12). The default rules missed it.

## The attack

A scheduled task lets an attacker's code run again after a reboot. I gave mine a name that looks like part of Windows. It runs as SYSTEM every time someone logs in, but all it does is open Calculator:

```powershell
schtasks /create /tn "WindowsUpdateCheck" /tr "powershell.exe -c calc.exe" /sc onlogon /ru System
```

## What Wazuh showed

No results. I searched by task name and by command line, and both came back empty.

![Searching for the task before I wrote a rule](screenshots/default-rules-no-result.png)

## My rule

Same approach as the LSASS one. Sysmon had the command line, so I wrote a rule to match it:

```xml
<rule id="100300" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)schtasks.{0,60}/create</field>
  <description>CUSTOM: Scheduled task created via schtasks (possible persistence)</description>
  <mitre>
    <id>T1053.005</id>
  </mitre>
  <group>persistence,</group>
</rule>
```

I deleted the task, created it again, and the rule fired.

![Custom rule 100300 firing](screenshots/custom-rule-100300.png)

![Rule 100300 in the Wazuh rules page](screenshots/rule-100300-definition.png)

## Limits

This fires on every task created with `schtasks`, and admins and installers do that too. On a real network I'd allow-list the known ones first. It also won't see tasks made another way, such as through the Task Scheduler window.

## Clean up

```powershell
schtasks /delete /tn "WindowsUpdateCheck" /f
```
