# 4. Rogue local admin

**MITRE ATT&CK:** T1136.001 (Create Local Account), T1098 (Account Manipulation)
**Target:** WIN11-01
**Caught by:** built-in rules 60109 (level 8) and 60154 (level 12)

## The attack

Once attackers are in, they often create their own admin account so they can come back later. I made one with a name that could pass for a backup account:

```powershell
net user sysbackup <password> /add
net localgroup Administrators sysbackup /add
```

![The commands I ran, password blanked out](screenshots/commands.png)

## What Wazuh showed

The built-in Windows rules caught every step:

| Rule | Level | What it saw |
|---|---|---|
| 60109 | 8 | User account enabled or created |
| 60110 | 8 | User account changed |
| 60154 | 12 | Administrators group changed |
| 60111 | 8 | User account disabled or deleted (my clean up) |

![Built-in rules firing for the new admin account](screenshots/builtin-rules-60109-60154.png)

60154 is the one I'd look at first. New accounts get created all the time, but a change to the Administrators group should always have a reason behind it.

## Clean up

```powershell
net localgroup Administrators sysbackup /delete
net user sysbackup /delete
```

Removing the account raised alerts too, including 60111:

![Definition of rule 60111](screenshots/rule-60111-definition.png)
