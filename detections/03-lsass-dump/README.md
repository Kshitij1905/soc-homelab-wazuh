# 3. LSASS credential dump

**MITRE ATT&CK:** T1003.001 (LSASS Memory)
**Target:** WIN11-01
**Caught by:** my rule 100200 (level 12). The default rules missed it.

## The attack

LSASS is the Windows process that holds login credentials in memory. Attackers dump it to steal them, and `comsvcs.dll`, which comes with Windows, can do that without any extra tools. From an admin PowerShell:

```powershell
$p = (Get-Process lsass).Id
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump $p C:\Windows\Temp\lsass2.dmp full
```

The first time, Microsoft Defender blocked it with "Access is denied". That's the result you'd want on a real machine. To test the SIEM on its own, I turned real-time protection off in the VM and ran it again. This time it went through.

## What Wazuh showed

Nothing useful. I searched for `comsvcs`, `MiniDump` and the dump file name, and got no results for any of them. No default rule had matched, so there was no alert to find.

## My rule

Sysmon logs every new process with its full command line, so I matched on that:

```xml
<rule id="100200" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)comsvcs\.dll.{0,15}MiniDump</field>
  <description>CUSTOM: Possible LSASS credential dump via comsvcs MiniDump</description>
  <mitre>
    <id>T1003.001</id>
  </mitre>
  <group>credential_access,</group>
</rule>
```

I ran the dump again and the alert came up at level 12.

![Custom rule 100200 firing](screenshots/custom-rule-100200.png)

![Rule 100200 in the Wazuh rules page](screenshots/rule-100200-definition.png)

## Limits

The rule only knows this one technique. A different dumping tool wouldn't have `comsvcs.dll` in its command line, so it wouldn't trigger this.

## Clean up

The dump file can contain real credentials, so delete it and turn Defender's real-time protection back on when you're done.
