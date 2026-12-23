# 1. SSH brute force

**MITRE ATT&CK:** T1110 (Brute Force)
**Target:** cyberhub (Ubuntu)
**Caught by:** built-in rule 5763 (level 10) and my rule 100100 (level 12)

## The attack

I made a throwaway account called `testuser` on cyberhub, then ran Hydra against it from Kali with ten wrong passwords:

```bash
printf 'a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n' > big.txt
hydra -l testuser -P big.txt ssh://192.168.133.30 -t 4
```

All ten failed, in about 7 seconds. Before that I'd done a shorter run with three wrong passwords and the right one, to see what a successful guess looks like.

## What Wazuh showed

Each failed login came up as rule 5760. After enough of them, the built-in brute force rule 5763 fired at level 10.

![Built-in rule 5763 among the failed logins](screenshots/builtin-rule-5763.png)

## My rule

Wazuh already had this one covered, so I wasn't filling a gap. I wanted to learn how correlation rules work, and to get a louder alert sooner. The built-in rule needs 8 failures in 2 minutes. Mine needs 5 from the same IP, and raises the alert to level 12.

```xml
<rule id="100100" level="12" frequency="5" timeframe="120">
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>CUSTOM: SSH brute force - 5 or more failed logins from same source IP</description>
  <mitre>
    <id>T1110</id>
  </mitre>
  <group>authentication_failures,</group>
</rule>
```

I restarted the Wazuh manager, ran the same Hydra command again, and it fired twice.

![Custom rule 100100 firing at level 12](screenshots/custom-rule-100100.png)

The cyberhub dashboard after all the runs:

![cyberhub dashboard showing 61 authentication failures](screenshots/cyberhub-dashboard.png)

*These screenshots were taken in Kali's browser, which was still on its default US time zone. That's why the times don't line up with the other detections.*
