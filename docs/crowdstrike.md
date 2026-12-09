# CrowdStrike Falcon: IOA rules, IOC guidance and hunting for NemesIIS and iis2bleed

> [!WARNING]
> **Not tested on a Falcon sensor.** CrowdStrike has not published a rule for these CVEs that we could find, and its documentation is behind a login. The patterns below come from behaviour reported by [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) and are checked only against sample strings (`python3 tests/test_crowdstrike.py`). Console labels, regex flavour and case-sensitivity may differ from what is described. Start every rule in **Detect**.

These rules work on the endpoint, so they catch a successful attack even when the network signatures in the main guide are bypassed or traffic never crosses the FortiGate. They detect post-exploitation behaviour, not the malicious request.

## Contents
1. [IOC Management](#1-ioc-management)
2. [Custom IOA rules](#2-custom-ioa-rules)
3. [Hunting queries](#3-hunting-queries)
4. [Rollout and tuning](#4-rollout-and-tuning)
5. [Sources and limits](#5-sources-and-limits)

## 1. IOC Management

**Add nothing for these CVEs yet.** Falcon's IOC Management accepts file hashes, domains and IP addresses. It cannot match a process chain, a command line or a file path, and the indicators reported so far are exactly those. Huntress describes a large, changing set of attacker IP addresses and published no list. Blocking them would be inaccurate and stale within hours.

What to do instead:
- Use the IOA rules in section 2 for the behaviour.
- If an investigation recovers a payload or tool, add its **SHA-256** under *Endpoint security > IOC management* with the action *Detect* first, then *Prevent* once confirmed.
- Domain and IP indicators appear to support only *Detect* or *No action* per the [CrowdStrike Terraform provider documentation](https://developer.crowdstrike.com/cac/terraform/provider/endpoint-security/resources/custom-ioc/), so they will not block.

## 2. Custom IOA rules

Create a rule group for Windows: **Endpoint security > Custom IOA rule groups > Create rule group** (platform *Windows*), then add each rule below and assign the group to the host group containing your IIS servers. Menu names vary by console version.

Each rule is also in [`crowdstrike/ioa-rules.json`](../crowdstrike/ioa-rules.json) with sample matching and non-matching values. Leave every field you do not need as `.*`.

### Rule 1: NemesIIS - IIS worker spawns shell or recon tool

Type: **Process Creation** | Severity: **High** | Start with: **Detect**

The core signal: an IIS worker process starting a shell or reconnaissance tool. The attack runs as `w3wp.exe`, so this catches NemesIIS **and** a later iis2bleed `machineKey` / ViewState attack. Some applications legitimately shell out; baseline for a week in Detect mode and exclude by **Command Line**. Do not add `vbc.exe` or `csc.exe`: ASP.NET starts them during normal compilation.

Parent Image Filename:
```
.*\\w3wp\.exe
```

Image Filename:
```
.*\\(cmd|powershell|pwsh|wscript|cscript|mshta|certutil|bitsadmin|whoami|hostname|ipconfig|net|net1|tasklist|netstat|nltest|systeminfo|quser|route|curl)\.exe
```

### Rule 2: NemesIIS - IIS worker command redirected to Temp o_ file

Type: **Process Creation** | Severity: **Critical** | Start with: **Detect**

Matches the loader Huntress observed: `cmd.exe` under `w3wp.exe` with output redirected to `C:\Windows\TEMP\o_<6 characters>.txt`. Very low false-positive risk, so this is the first rule to move to blocking.

Parent Image Filename:
```
.*\\w3wp\.exe
```

Image Filename:
```
.*\\cmd\.exe
```

Command Line:
```
.*>\s*"?C:\\Windows\\TEMP\\o_[a-z0-9]{6}\.txt.*
```

### Rule 3: NemesIIS - exploit check marker in command line

Type: **Process Creation** | Severity: **High** | Start with: **Detect**

Matches the marker string reported by Huntress for the one-request check (`cmd /c echo NEMESIIS-RCE:<token>`). Attackers can change it, so treat a hit as confirmation and a miss as meaningless.

Command Line:
```
.*NEMESIIS-RCE:.*
```

### Rule 4: NemesIIS - Temp o_ output file written by cmd

Type: **File Creation** | Severity: **High** | Start with: **Detect**

File-write view of the same `o_` artifact. Overlaps with rule 2, but still fires if the process-creation event is missed.

Image Filename:
```
.*\\cmd\.exe
```

File Path:
```
.*\\Windows\\Temp\\o_[a-z0-9]{6}\.txt
```

## 3. Hunting queries

Run these in **Next-Gen SIEM / Advanced event search** over the last 14 days (activity was first reported on 9 December 2026). Event and field names follow Falcon's `ProcessRollup2` events; adjust if your tenant differs.

IIS worker starting a shell or recon tool:
```
#event_simpleName=ProcessRollup2 ParentBaseFileName=w3wp.exe
| in(field=FileName, values=[cmd.exe, powershell.exe, pwsh.exe, whoami.exe, hostname.exe, ipconfig.exe, net.exe, net1.exe, tasklist.exe, netstat.exe, systeminfo.exe, nltest.exe, certutil.exe, curl.exe], ignoreCase=true)
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

Huntress artifacts anywhere:
```
#event_simpleName=ProcessRollup2 CommandLine=/NEMESIIS-RCE:|o_[a-z0-9]{6}\.txt/i
| table([@timestamp, ComputerName, ParentBaseFileName, FileName, CommandLine])
```

Compile bursts, as a weak signal only (`vbc.exe` under `w3wp.exe` is normal; look for sudden spikes on a server):
```
#event_simpleName=ProcessRollup2 ParentBaseFileName=w3wp.exe FileName=vbc.exe
| bucket(span=1h, function=count(as=compiles), field=[aid, ComputerName])
| sort(compiles, order=desc)
```

A hit means the server may be compromised, not just probed. See section 7 of the [main guide](../README.md#7-hunt-for-compromise) for what else to check on the host.

## 4. Rollout and tuning

1. **Patch first.** These rules detect; they do not stop the vulnerability.
2. Create the rule group, add the four rules in **Detect** and assign it to a small group of IIS servers.
3. Review detections for a week. Exclude known-good applications with a more specific **Command Line** or **Parent Command Line** (the application pool name appears in the `w3wp.exe` command line), not by loosening the image names.
4. Move rules 2 and 3 to *Kill process* or *Block execution* first; they have almost no legitimate matches. Move rule 1 only after baselining.
5. Test safely on a server you own: from `cmd.exe` run `cmd /c echo NEMESIIS-RCE:test` to check rule 3 (it needs no web server). Rules 1 and 2 need `w3wp.exe` as the parent, so test them with a planned, harmless test page only if your change process allows it.

## 5. Sources and limits

- Behaviour: [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) (process chains, the `o_` output files, the marker, first commands). Parts of that page were read only as a summary.
- Rule structure and field names: the [CrowdStrike developer documentation](https://developer.crowdstrike.com/api-reference/collections/custom-ioa/) and a public [exported Falcon rule](https://github.com/cs-shadowbq/blueteam-ioa-rules) (fields such as Parent Image Filename and Image Filename; actions Detect and Block Execution).
- IOC types and actions: the [CrowdStrike Terraform provider docs](https://developer.crowdstrike.com/cac/terraform/provider/endpoint-security/resources/custom-ioc/).
- **Unverified:** the regex engine and case-sensitivity (patterns avoid lookarounds and are written to work case-insensitively; if your console is case-sensitive, add a case-insensitive flag if supported or list the variants); the exact File Creation field names; the exact action labels in your console; and the hunting query syntax on your tenant.
- Detection only works if the Falcon sensor is installed on the IIS servers and the policy is not in a reduced-functionality state.
- An attacker who renames the output file or uses another command shape evades rules 2 to 4. Rule 1 is the durable one.
