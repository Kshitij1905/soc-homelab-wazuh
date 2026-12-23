# 2. Encoded PowerShell

**MITRE ATT&CK:** T1059.001 (PowerShell)
**Target:** WIN11-01
**Caught by:** built-in rule 92057 (level 12)

## The attack

Attackers often base64-encode a PowerShell command so it's hard to read in the logs. I did the same with a harmless one:

```powershell
$cmd = 'Write-Host "simulated attacker payload"; whoami'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -EncodedCommand $enc
```

It just prints a line of text and the current username.

## What Wazuh showed

I searched for the flag in the command line:

```
data.win.eventdata.commandLine:*EncodedCommand*
```

Rule 92057 had already caught it at level 12.

![Built-in rule 92057 firing](screenshots/builtin-rule-92057.png)

## Why I didn't write a rule

I opened the built-in rule to see how it works. It looks for PowerShell starting another PowerShell with `-EncodedCommand`, and it covers shortened versions such as `-e` and `-en` too. A second rule from me would only have doubled the alerts.

It does need the parent process to be PowerShell as well, so an encoded command started from something else would need a different rule to catch it.

![Definition of rule 92057](screenshots/rule-92057-definition.png)
