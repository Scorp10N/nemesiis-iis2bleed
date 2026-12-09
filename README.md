# FortiGate IPS signatures for NemesIIS and iis2bleed

Custom FortiGate IPS signatures and a deployment guide for two Microsoft IIS vulnerabilities fixed on **8 December 2026**. Last updated **9 December 2026**.

> [!WARNING]
> **These signatures have not been tested on a FortiGate or against a working exploit.** They pass offline regex tests only. Deploy in Monitor mode first. They are a stopgap and **do not replace patching**. No warranty. This is not a Fortinet, Microsoft or Corelight product.

## Contents
1. [The vulnerabilities](#1-the-vulnerabilities)
2. [Patch first](#2-patch-first)
3. [The signatures](#3-the-signatures)
4. [Deploy on FortiGate](#4-deploy-on-fortigate)
5. [Test](#5-test)
6. [Server-side mitigations](#6-server-side-mitigations)
7. [Hunt for compromise](#7-hunt-for-compromise) (includes [CrowdStrike Falcon](docs/crowdstrike.md))
8. [Limitations](#8-limitations)
9. [Sources](#9-sources)

## 1. The vulnerabilities

| | NemesIIS | iis2bleed |
|---|---|---|
| CVE | CVE-2026-142748 | CVE-2026-145705 |
| Impact | Pre-authentication remote code execution | Memory disclosure that can expose `web.config` and `machineKey`, leading to code execution; server crash |
| CVSS 3.1 | 9.8 | 7.5 (scored for the disclosure) |
| Component | ASP.NET on .NET Framework (not ASP.NET Core) | `http.sys`, HTTP/2 and HTTP/3 (not HTTP/1.1) |

**Status as of 9 December 2026:**
- **NemesIIS is being exploited.** [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) reports activity starting 9 December against about 400 IIS servers in about 200 organizations in its telemetry, and [watchTowr](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/) also lists it as exploited. Public proof-of-concept code exists. Microsoft's advisory and the CISA KEV catalog did not yet list it as exploited at the time of the sources we read.
- **iis2bleed:** the researchers have shown the attack but had not released their exploit; Huntress had not seen it used in the NemesIIS activity. Treat it as likely to follow.
- **Be careful with public "PoC" repositories.** Many appeared within hours and are unvetted. Do not run them on anything you care about.

This changes quickly. Check the sources in section 9.

## 2. Patch first

- **NemesIIS** is fixed by the **.NET Framework** security update. Check the fixed build for your branch in the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748).
- **iis2bleed** is fixed by the **Windows** cumulative update.

These KB numbers are as published on [iis2bleed.com](https://iis2bleed.com/). Confirm them in the [Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705).

| Windows | KB | Hotpatch |
|---|---|---|
| Server 2025 | KB5134635 | KB5134633 |
| Server 2022 | KB5133464 | |
| Server 2019, Windows 10 1809 | KB5134640 | |
| Windows 11 24H2, 25H2, 26H2 | KB5135566 | KB5135659 |
| Windows 11 26H1 | KB5135564 | |
| Windows 10 21H2, 22H2 | KB5134642 | |

Restart after updating. For iis2bleed, **after** patching, rotate `machineKey`, connection-string passwords and other secrets in `web.config`. A key rotated before patching can be read again. If the old key encrypted stored data, back up and plan re-encryption first.

## 3. The signatures

File: [`signatures/iis-fortigate.sig`](signatures/iis-fortigate.sig), one signature per line.

| ID | Name | Detects | Based on | Start with |
|---|---|---|---|---|
| 9101 | `IIS.NemesIIS.DotDir.Quote` | Odd dot directory and Unicode quote in the path | Corelight | Block |
| 9102 | `IIS.NemesIIS.DotDir.U20xx` | `/...` with a general punctuation character such as `U+2028` or a dash (broad) | Corelight | **Monitor** |
| 9103 | `IIS.NemesIIS.VBCode.URI` | VB.NET code structure in the URL | Corelight | Block |
| 9104 | `IIS.NemesIIS.Cookieless.Traversal` | Cookieless session token followed by `../` | Own heuristic | Monitor |
| 9105 | `IIS.NemesIIS.Cookieless.QueryPath` | Cookieless token with `..?\..` | Corelight | Block |
| 9106 | `IIS.NemesIIS.FullwidthQuote.DotDot` | Fullwidth quote with `..` segment | Corelight | Block |
| 9107 | `IIS.NemesIIS.ExtSource.Breakout` | Quote, comma, number, `)`, line break | Microsoft Azure WAF guidance | Block |
| 9111 | `IIS.Bleed.MultiRange` | Any request for more than one byte range | iis2bleed research | **Monitor** (see note) |
| 9112 | `IIS.Bleed.ShortName.Config` | `WEB~1.CON`-style requests | iis2bleed research | Block |

"Start with Block" means after the validation in [section 5](#5-test).

**Note on 9111:** iis2bleed does not affect HTTP/1.1. If you have confirmed that only HTTP/1.1 reaches the server, blocking adds nothing and may break PDF viewers and download tools. Block only if you cannot force HTTP/1.1.

## 4. Deploy on FortiGate

### 4.1 Create the signatures

In the GUI, go to **Security Profiles > IPS Signatures > Create New** and paste one `F-SBID(...)` line per signature. Menu names vary between FortiOS versions.

Pasting in the GUI avoids CLI quoting problems: the regexes contain backslashes, and the signature text contains double quotes, which `config ips custom` may need escaped.

If an attack ID collides with one of your custom signatures, change `--attack_id`.

### 4.2 Add them to an IPS sensor

Create a sensor for your IIS servers, add the custom signatures with the actions from the table, and enable packet logging while tuning (decrypted packet logs can hold cookies and passwords, so restrict access and retention). Keep your FortiGuard server-side signatures in the same sensor. If Fortinet releases signatures for these CVEs, prefer theirs.

### 4.3 Decrypt HTTPS

> [!CAUTION]
> **This can cause an outage.** Try it on one site, in a maintenance window, with a rollback ready.
> - Load the certificate for **every hostname** served; `server-cert` accepts a list.
> - The FortiGate holds its own copy. **Repeat every certificate renewal on the FortiGate**, including automated (ACME) ones, or HTTPS fails when the old copy expires.
> - Sites using client certificates (mTLS) may break behind deep inspection. Test or exclude them.

Without decryption the IPS cannot see URLs or headers. Import the server certificate and private key, then create an SSL inspection profile that protects the server.

```
config firewall ssl-ssh-profile
    edit "iis-server-inspection"
        set server-cert-mode replace
        set server-cert "<your-server-cert>"
        config https
            set ports 443
            set status deep-inspection
        end
        set supported-alpn http1-1
    next
end
```

`set supported-alpn http1-1` is meant to force HTTP/1.1, which iis2bleed does not affect. **Verify it** (see section 5); behaviour can depend on FortiOS version and inspection mode.

### 4.4 Apply to the inbound policy

```
config firewall policy
    edit <policy-id>
        set utm-status enable
        set ssl-ssh-profile "iis-server-inspection"
        set ips-sensor "<your-iis-sensor>"
        set logtraffic all
    next
end
```

### 4.5 Block HTTP/3

Deny **UDP 443** to the IIS servers, in a policy placed above the accept policy. If the servers are published through a VIP, make sure the deny policy matches VIP traffic (`set match-vip enable`).

## 5. Test

### Offline

```sh
python3 build.py                 # regenerate the signature file
python3 tests/test_signatures.py
python3 tests/test_crowdstrike.py
```

### On the FortiGate

Set the signatures to **Monitor**. From a client whose traffic goes through the policy, send these inert requests to a test server **you own or are authorized to test**. They have the shapes the signatures look for and carry no code.

```sh
curl -k --globoff "https://<test-server>/ipstest%22,1)%0a"        # expect 9107
curl -k "https://<test-server>/ipstest~1.con"                     # expect 9112
curl -k --http1.1 -H "Range: bytes=0-0,1-1" "https://<test-server>/<static-file>"   # expect 9111
```

Check **Log & Report** for IPS events. If nothing appears, check HTTPS decryption and that the traffic matches the right policy.

Confirm the protocol actually used:

```sh
curl -sk --http2 -o /dev/null -w '%{http_version}\n' https://<server>/    # expect 1.1
```

Also check the `cs-version` field in the IIS logs, which shows what reaches the server.

Run in Monitor mode against real traffic, review hits, then switch to Block. Watch IPS CPU load: 9107 is a long signature (about 1,800 characters).

## 6. Server-side mitigations

For use until patched. These cover **iis2bleed**. For NemesIIS we know of no server-side workaround that replaces the update.

**Turn off HTTP/2 and HTTP/3** (the strongest option). It affects every `http.sys` service on the machine, breaks anything that requires HTTP/2 such as gRPC, and needs a reboot.

Record existing values first with `reg query HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`. To roll back, restore them (delete any value that did not exist before) and reboot.

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
foreach ($n in 'EnableHttp2Tls','EnableHttp2Cleartext','EnableHttp3') {
    New-ItemProperty -Path $k -Name $n -PropertyType DWord -Value 0 -Force
}
```

**Deny `~` in URLs.** This closes only the 8.3 short-name route to `web.config`; the over-read and crash remain. Check that no legitimate URL uses `~`.

```xml
<system.webServer>
  <security>
    <requestFiltering>
      <denyUrlSequences>
        <add sequence="~" />
      </denyUrlSequences>
    </requestFiltering>
  </security>
</system.webServer>
```

## 7. Hunt for compromise

**NemesIIS**
- Encoded quotation marks or line separators in request paths.
- Unexpected child processes of `w3wp.exe` and new files in web directories.
- An error response does not mean the attempt failed. Huntress saw many HTTP 500s, and a 404 on a crafted path does not prove a server is patched.
- Process chains reported by [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet): `w3wp.exe` starting `vbc.exe` (twice per compile), `w3wp.exe` starting `cmd.exe` with output redirected to `C:\Windows\TEMP\o_<6 characters>.txt`, and `w3wp.exe` starting `whoami.exe` or `hostname.exe` directly.
- Reported first commands: `whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat -ano`, `net user`.
- Also check for new `.aspx` files, new local or domain accounts, scheduled tasks and IIS modules.
- If a server was unpatched and reachable, treat unexplained hits as a possible compromise, not only an attempt.
- **CrowdStrike Falcon:** custom IOA rules, IOC guidance and hunting queries are in [docs/crowdstrike.md](docs/crowdstrike.md). They are untested on a sensor.

**iis2bleed**
- 404s for 8.3 names such as `WEB~1.CON`, followed by 206 responses to the same client.
- On a TLS-terminating proxy: a multipart 206 part whose range end is below its start.
- Unexpected bugchecks `0x3B` or `0x12E`.

## 8. Limitations

- **Not validated on FortiOS.** The Python tests accept a match in the raw, decoded or slash-normalised URL; a real FortiGate may be stricter. Minimum FortiOS and IPS engine versions are unknown.
- **Signature length.** Current Fortinet documentation allows 4,095 characters. Some older releases allowed only 512 or 1,023, and would reject 9107 (and, at 512, 9101).
- **9107 can false-positive** on code-like text in query strings and on some unusual Hebrew sequences. It also does not cover every VB.NET number or whitespace form.
- **Tested against the request shape of a public detection template**, not against a live exploit or a FortiGate. A variant, or an attack that FortiGate parses differently, could bypass the signatures. Huntress notes paths over 259 characters skip a framework check, so padded paths are expected; 9107 does not depend on path length.
- **Plain HTTP is attacked too.** Apply the IPS sensor to HTTP as well as decrypted HTTPS.
- **Heavy encoding.** If the hex digits themselves are encoded (`%25%32%32`), detection depends on FortiGate decoding the URL.
- **9102 is noisy by design.** It is about as broad as the Corelight rule it follows.
- **9111 may affect legitimate clients.** Some PDF viewers and download tools request multiple ranges.
- **Traffic that bypasses the FortiGate is not covered**, including internal east-west traffic.

Corrections and on-device test results are welcome as issues or pull requests.

## 9. Sources

- [Searchlight Cyber: NemesIIS](https://www.slcyber.io/research/nemesiis)
- Corelight detections (BSD 3-Clause), `github.com/corelight/cve-2026-142748`: **no longer reachable on 9 December 2026** (HTTP 404). The signatures derived from it are kept here under its license.
- [Huntress: exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Microsoft: upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [watchTowr: NemesIIS](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/)
- [iis2bleed research (Pietro Foroni, HWG Sababa)](https://iis2bleed.com/)
- [Fortinet: custom IPS signature syntax](https://docs.fortinet.com/document/ipsengine/latest/custom-ips-and-application-control-signature-syntax-guide/846037/context)

## License

BSD 3-Clause. Parts are adapted from Corelight's work; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
