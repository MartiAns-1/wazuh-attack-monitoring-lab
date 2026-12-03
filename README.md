# Wazuh Attack Monitoring Lab

**SOC Analyst Bootcamp · Team Sentinel · Author: Deo**

I discovered that Wazuh sees an account-creation and privilege-escalation attack even with default logging, but it only tells the full story once Sysmon (Windows) and Auditd (Linux) are added. I built a small Wazuh lab, ran the same attack twice, and read the results from the Wazuh dashboard, not from the terminals.

**My answer: PARTIALLY.** Default logging caught the new accounts and the admin change. Sysmon and Auditd added the command line and the file detail. Two things are still open: I did not capture an Auditd hit for `useradd`, and my custom Auditd rule needs filtering for Wazuh's own noise.

## Contents

- [The Lab Environment](#the-lab-environment)
- [What I Attacked and How](#what-i-attacked-and-how)
- [Run 1: Default Logging](#run-1-default-logging)
- [Run 2: Sysmon and Auditd](#run-2-sysmon-and-auditd)
- [Visibility Gaps and My Answer](#visibility-gaps-and-my-answer)
- [Problems I Solved](#problems-i-solved)
- [What I Learned](#what-i-learned)
- [Evidence Index](#evidence-index)

## The Lab Environment

The table below shows the two machines in the lab. Both are VirtualBox VMs on a host-only network, so they can talk to each other but not to the internet.

| | VM 1 | VM 2 |
|---|---|---|
| Hostname | `WIN-AGENT` (registered name in Wazuh) | `wazuh-anselm` |
| OS | Windows 10 Pro | Ubuntu Server |
| Role | Windows endpoint (Wazuh agent 001, v4.14.9) | Wazuh server: manager, indexer and dashboard in one machine |
| IP address | 192.168.56.102 | 192.168.56.x (it showed as .105 in earlier sessions and .107 in the dashboard address) |

The Windows event log reports the computer name `DESKTOP-DQGRQL8`. `WIN-AGENT` is the name the machine was registered under in Wazuh. The Ubuntu server is also monitored as the manager's own host.

### Network Diagram

```
        [ Host-only network 192.168.56.0/24 ]
              /                      \
             /                        \
 [ VM 1: WIN-AGENT ]          [ VM 2: wazuh-anselm ]
   Windows 10 Pro               Ubuntu Server
   192.168.56.102               Wazuh manager + indexer + dashboard
   Wazuh agent  ------------->  receives events, raises alerts
```

### Verification

Before attacking anything, I checked the Wazuh dashboard. I discovered that the Windows agent was listed as Active and reporting.

![Evidence 1: Wazuh Endpoints page with WIN-AGENT active](images/01-agents-active.jpg)

*Evidence 1: Wazuh Endpoints page. `WIN-AGENT` (agent 001) is Active.*

## What I Attacked and How

I played the attacker on both machines, and repeated the same steps in each run with new account names.

| Step | Windows | Linux |
|---|---|---|
| 1. Create a user | `net user svc_backup ... /add` | `useradd testsvc3` |
| 2. Raise privileges | add the user to Administrators | `usermod -aG sudo` |
| 3. Touch a sensitive file | n/a | `sudo cat /etc/shadow` |
| 4. Mistype a password | n/a | wrong sudo password |

- **Run 1** used default logging only. On Windows I switched on four audit policies (User Account Management, Security Group Management, Logon and Process Creation). Ubuntu used its normal system and authentication logs.
- **Run 2** repeated the attack (`svc_backup2` on Windows, `testsvc4` on Linux) after I installed Sysmon on Windows and Auditd on Ubuntu, and added one custom Wazuh rule.

**A note on time:** the dashboard shows event times about 8 hours earlier than the machine clocks. In this write-up I quote the machine clock.

## Run 1: Default Logging

### Windows: a new account, then an administrator

I created the account `svc_backup` at 14:27 on 21 Oct 2026. The `net user` output shows it is a member of Administrators and Users.

![Evidence 2: net user svc_backup on the Windows machine](images/02-win-net-user-svc_backup.jpg)

*Evidence 2: `net user svc_backup` on the Windows machine.*

I discovered that Wazuh raised rule 60109, "User account enabled or created", at level 8 (Windows event 4720).

![Evidence 3: Wazuh alert for Windows event 4720](images/03-win-event-4720.jpg)

*Evidence 3: event 4720 in Wazuh, rule 60109, level 8.*

I then added the account to the Administrators group. I discovered that event 4732 raised two alerts: rule 60154, "Administrators Group Changed", at **level 12**, and rule 60170, "Users Group Changed", at level 5. The level 12 alert was the clearest escalation signal of the run.

![Evidence 4: Wazuh alerts for event 4732](images/04-win-event-4732-alerts.jpg)

*Evidence 4: rules 60154 (level 12) and 60170 (level 5).*

### Windows: what default logging did not show

I discovered that the default process-creation event (event 4688, rule 67027) records that a program started, who started it and its parent process, but the **Process Command Line field is empty** in my lab. An analyst sees that a program ran, but not what was typed. The example below is a background process from 23 Oct, used to show what default logging gives.

![Evidence 5: event 4688 with an empty command line](images/10-win-event-4688-no-commandline.jpg)

*Evidence 5: event 4688, Process Command Line is empty.*

![Evidence 6: the same event in JSON](images/11-win-event-4688-json.jpg)

*Evidence 6: the same event in JSON, with a parent process and no command line.*

### Linux: the user was caught, the rest looked ordinary

I ran these commands on the Ubuntu server.

![Evidence 7: the commands I ran on Ubuntu](images/05-linux-commands-run1.jpg)

*Evidence 7: `useradd`, `usermod` and `cat /etc/shadow` on the Ubuntu server.*

I discovered that creating `testsvc3` at 14:30:58 raised rule 5902, "New user added to the system", and rule 5901, "New group added to the system", both at level 8, plus rule 5402 for the sudo command that ran it.

![Evidence 8: searching useradd in Wazuh](images/06-linux-useradd-alerts.jpg)

*Evidence 8: searching `useradd` returns rules 5402, 5902 and 5901.*

I discovered that the next two steps looked like normal sudo use. `usermod -aG sudo` (14:31:26) and `sudo cat /etc/shadow` (14:31:40) both show only as rule 5402, "Successful sudo to ROOT executed", at level 3. I found them by keyword search, because sudo writes the full command into the log. No alert said a user had joined the sudo group or that the password file had been read.

![Evidence 9: searching usermod](images/07-linux-usermod-sudo-alert.jpg)

*Evidence 9: `usermod` returns one hit, the generic sudo alert.*

![Evidence 10: searching shadow](images/08-linux-shadow-sudo-alert.jpg)

*Evidence 10: `shadow` returns one hit, the same generic alert.*

I also mistyped my sudo password on purpose. I discovered that Wazuh caught it with a default rule, 5557, "unix_chkpwd: Password check failed", at level 5, at 14:30:48 and again at 14:32:16. Each came with a second alert in the same second.

![Evidence 11: rule 5557 in Run 1](images/09-linux-wrong-password-rule5557.jpg)

*Evidence 11: rule 5557 in Run 1, with the raw log line.*

## Run 2: Sysmon and Auditd

On 22 Oct I installed Sysmon on Windows and Auditd on Ubuntu, and pointed Wazuh at the Auditd log. Auditd watches the identity files and the sudoers file, and logs every command that runs:

```
-w /etc/passwd  -p wa  -k identity
-w /etc/shadow  -p rwa -k identity
-w /etc/group   -p wa  -k identity
-w /etc/sudoers -p wa  -k sudo_changes
-a always,exit -F arch=b64 -S execve -k exec_cmds
```

![Evidence 12: the Auditd rules loaded on Ubuntu](images/12-auditd-rules-loaded.jpg)

*Evidence 12: the five Auditd rules loaded on the Ubuntu server.*

Wazuh's built-in audit rule is level 0, so on its own it raises no alert. I wrote one custom rule that fires when an event carries the `identity` key:

```xml
<rule id="100100" level="8">
  <if_sid>80700</if_sid>
  <field name="audit.key">identity</field>
  <description>Auditd: identity file touched</description>
</rule>
```

I also added a sibling rule, 100101 at level 10, for the `sudo_changes` key. I left out a rule for `exec_cmds` because it would raise an alert for every command.

### Windows: Sysmon shows what was typed

I created `svc_backup2` at 22:16 and added it to Administrators.

![Evidence 13: net user svc_backup2](images/13-win-net-user-svc_backup2.jpg)

*Evidence 13: `net user svc_backup2`, a member of Administrators and Users.*

I discovered that Wazuh now shows the command line. The Sysmon event gives `C:\Windows\system32\net1 user svc_backup2`, the SHA256 hash of the program, the company and integrity level High.

![Evidence 14: the Sysmon event](images/14-sysmon-event-commandline-hash.jpg)

*Evidence 14: the Sysmon event, with command line, hash and integrity level.*

The same event also gives the parent process, `net.exe` with the same arguments, and the parent process ID.

![Evidence 15: the parent process](images/15-sysmon-event-parent-process.jpg)

*Evidence 15: the parent command line, parent image and parent process ID.*

I discovered that Sysmon also feeds Wazuh's own rules (92031, 92021 and 92066, levels 3 to 4).

![Evidence 16: Sysmon-based alerts](images/16-sysmon-alerts-list.jpg)

*Evidence 16: Sysmon-based alerts on `WIN-AGENT`.*

The normal Windows alerts did not go away. I discovered that event 4722 shows `svc_backup2` enabled by the user `anselm`, and event 4732 shows a member added to the Administrators group, three alerts in all at 22:16.

![Evidence 17: event 4722](images/17-win-event-4722-svc_backup2.jpg)

*Evidence 17: event 4722 for `svc_backup2`.*

![Evidence 18: event 4732](images/18-win-event-4732-administrators.jpg)

*Evidence 18: event 4732, a member added to the Administrators group.*

### Linux: Auditd shows the file and the program

I discovered that access to `/etc/shadow` now raises my custom rule 100100 at level 8. The alert shows the file name, the audit key `identity`, the program (`unix_chkpwd`, which sudo uses to check the password), the user ID (auid 1000) and the terminal (tty1).

![Evidence 19: the Auditd alert for /etc/shadow](images/19-auditd-shadow-event-detail.jpg)

*Evidence 19: rule 100100 on `/etc/shadow`, with the program, user ID and key.*

I discovered that the same rule also fires on Wazuh's own processes. Rule 100100 gave 28 hits in total, and six alerts in two minutes came from `wazuh-syscheckd` and `wazuh-modulesd` reading `/etc/shadow`. In a real SOC this noise has to be filtered out, or it hides the alerts that matter.

![Evidence 20: six alerts of rule 100100 in two minutes](images/20-auditd-rule-100100-six-alerts.jpg)

*Evidence 20: six alerts of rule 100100 in two minutes.*

![Evidence 21: an alert caused by wazuh-syscheckd](images/21-auditd-noise-wazuh-syscheckd.jpg)

*Evidence 21: one of them was caused by `wazuh-syscheckd`.*

I discovered that Auditd also saw the sudo group change that Run 1 only showed as a generic sudo alert. Searching `rule.id:100100 AND data.audit.exe:"/usr/sbin/usermod"` returned five alerts at 22:19:10, with the program `/usr/sbin/usermod`, the key `identity` and the terminal `pts0`. I did not capture an equivalent hit for `useradd`.

![Evidence 22: rule 100100 for usermod](images/22-auditd-usermod-alert.jpg)

*Evidence 22: rule 100100 for `/usr/sbin/usermod`.*

Finally, I discovered that the wrong sudo password at 22:20:35 raised rules 5557 ("unix_chkpwd: Password check failed") and 5503 ("PAM: User login failed"), both level 5. These are default rules, so this detection does not depend on Auditd.

![Evidence 23: failed authentication alerts in Run 2](images/23-failed-auth-alerts-run2.jpg)

*Evidence 23: the two failed-authentication alerts.*

The overview for the 24 hours after Run 2 shows 1,994 alerts, 5 of them at level 12 or above, 3 authentication failures and 32 successes.

![Evidence 24: Wazuh overview after Run 2](images/24-overview-after-run2.jpg)

*Evidence 24: the Threat Hunting overview, taken on 23 Oct.*

## Visibility Gaps and My Answer

| Attacker step | Run 1 (default logging) | Run 2 (Sysmon and Auditd) | Gap closed? |
|---|---|---|---|
| Windows account created | Alerted, rule 60109 (level 8) | Alerted again (event 4722), plus the Sysmon command line | Already visible |
| Added to Administrators | Alerted, rule 60154 (level 12) | Alerted again (event 4732) | Already visible |
| What was typed: command line, parent, hash | Not in the 4688 process event | Shown by Sysmon | **Yes** |
| Linux user created | Alerted, rules 5902 and 5901 (level 8) | No Auditd hit captured for `useradd` | Not shown |
| Added to the sudo group | Only the generic rule 5402 (level 3) | Rule 100100 (level 8) for `usermod` | **Yes** |
| `/etc/shadow` read | Only the generic rule 5402 (level 3) | Rule 100100 (level 8), with program, user ID and terminal | **Yes**, with noise |
| Wrong sudo password | Default rules 5557 and 5503 (level 5) | Same default rules | Not needed |

**The question I set out to answer:** if someone creates a user account and raises its privileges, does the SOC see it in Wazuh, and how much detail does it get?

**My answer: PARTIALLY.**

- **What default logging gives:** alerts for the new accounts and the Administrators change (level 12), and a generic sudo alert on Linux. It gives no command line and no file name.
- **What Sysmon adds:** the command line, parent process, hash and integrity level on Windows.
- **What Auditd adds:** alerts on the identity files and on `usermod`, with the program, user ID and terminal, once a custom rule exists. The rule also fires on Wazuh's own processes and needs filtering.
- **What I did not show:** an Auditd hit for `useradd`, and the filtered version of rule 100100. These are the next steps towards a YES.

## Problems I Solved

| Problem | What fixed it |
|---|---|
| VirtualBox would not start a VM: disk full | Freed disk space on the laptop |
| Windows VM had no internet | Added a NAT adapter and reconnected the host Wi-Fi |
| PowerShell download typos (`-OutFile`, `Sysmon.zip`) | Corrected the command and the file name |
| Windows agent would not start | A missing `<` in `ossec.conf` |
| Manager would not start (XML error 1226) | A missing `>` in the Auditd block; I deleted it and appended a clean one |
| Dashboard said "No API available" | Restarted the indexer after a low-RAM boot |
| Searches returned nothing with `agent.id:000` | Used plain keywords instead |

## What I Learned

- Default alerts tell you that something happened; extra logging tells you how it happened.
- A custom rule is only useful when it is tested and filtered. Mine caught real activity and Wazuh's own noise.
- Test every config change with `sudo /var/ossec/bin/wazuh-analysisd -t` before restarting the manager, because one missing character stopped mine.
- Give the VMs enough memory, or start them one at a time, so the indexer does not fail at boot.
- Take each screenshot as I go, and note the clock offset between the dashboard and the machines.

## Evidence Index

| Evidence | Description | Section |
|---|---|---|
| 1 | Wazuh Endpoints page, `WIN-AGENT` active | The Lab Environment |
| 2 | `net user svc_backup` on Windows | Run 1: Windows |
| 3 | Event 4720, rule 60109 | Run 1: Windows |
| 4 | Event 4732, rules 60154 and 60170 | Run 1: Windows |
| 5 | Event 4688, empty command line | Run 1: Windows |
| 6 | Event 4688 in JSON | Run 1: Windows |
| 7 | Commands run on Ubuntu | Run 1: Linux |
| 8 | Search `useradd`, rules 5402, 5902, 5901 | Run 1: Linux |
| 9 | Search `usermod`, rule 5402 | Run 1: Linux |
| 10 | Search `shadow`, rule 5402 | Run 1: Linux |
| 11 | Rule 5557, wrong password | Run 1: Linux |
| 12 | Five Auditd rules loaded | Run 2 |
| 13 | `net user svc_backup2` | Run 2: Windows |
| 14 | Sysmon event: command line and hash | Run 2: Windows |
| 15 | Sysmon event: parent process | Run 2: Windows |
| 16 | Sysmon-based alerts (92031, 92021, 92066) | Run 2: Windows |
| 17 | Event 4722 for `svc_backup2` | Run 2: Windows |
| 18 | Event 4732, Administrators | Run 2: Windows |
| 19 | Rule 100100 on `/etc/shadow` | Run 2: Linux |
| 20 | Six alerts of rule 100100 | Run 2: Linux |
| 21 | Alert caused by `wazuh-syscheckd` | Run 2: Linux |
| 22 | Rule 100100 for `usermod` | Run 2: Linux |
| 23 | Failed-authentication alerts, rules 5557 and 5503 | Run 2: Linux |
| 24 | Wazuh overview after Run 2 | Run 2: Linux |
