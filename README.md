# fast-traceroute

A fast traceroute tool for Windows with both a command-line interface and a WinForms GUI. Inspired by NirSoft's [CountryTraceRoute](https://www.nirsoft.net/utils/country_traceroute.html), it sends one probe per TTL in a single burst and collects replies asynchronously, so a trace takes roughly one timeout rather than `hops × timeout`.

## Features

- ICMP traceroute for IPv4 and IPv6 via `IcmpSendEcho2` / `Icmp6SendEcho2`, including OS-measured RTT for TTL-expired replies.
- Hybrid TCP mode: TCP port probes with ICMP-filled intermediate hops, no admin rights and no packet-capture driver.
- Parallel reverse DNS using both DNS and NetBIOS name lookups.
- Optional GeoIP/ASN enrichment (AS number, company, country) through `mmdbinspect` and an MMDB database.
- GUI with three overlapping tries, method and port selection, and read-only recent-host suggestions from `CountryTraceRoute.cfg`.
- Runs on PowerShell 3.0 / .NET Framework 4.0 and newer.

## Requirements

- Windows with PowerShell 3.0 on .NET Framework 4.0 (included out of the box on Windows 8 and newer).
- Windows 7 SP1, Windows Server 2008 R2 SP1 and Windows Server 2008 SP2 need .NET Framework 4.0 and PowerShell 3.0 installed first.

<details>
<summary>Upgrading older Windows to PowerShell 3+ / .NET 4+</summary>

**Quick path — powershell-upgrade**

[arcadesdude/powershell-upgrade](https://github.com/arcadesdude/powershell-upgrade) ships `Upgrade-PowerShell.ps1`. It upgrades Windows 7 SP1 and Windows Server 2008 R2 SP1 to PowerShell 5.1 + .NET Framework 4.5.2; Windows Server 2008 SP2 tops out at PowerShell 3.0 (`-Version 3.0`). Multiple reboots may be needed. Passing `-Username`/`-Password` for unattended runs leaves credentials in plaintext in the registry until the script finishes.

```powershell
.\Upgrade-PowerShell.ps1 -Version 5.1 -Verbose
```

**Manual path**

1. .NET Framework 4.0 Runtime: [download link](https://dotnet.microsoft.com/download/dotnet-framework/net40) or [alternative download link](https://www.microsoft.com/download/details.aspx?id=17718).
2. Windows Management Framework 3.0, which includes PowerShell 3.0: [download link](https://www.microsoft.com/download/details.aspx?id=34595).

</details>

### Optional

- [mmdbinspect](https://github.com/maxmind/mmdbinspect) ≥ 2.0.0 — [download link](https://github.com/maxmind/mmdbinspect/releases).
- An MMDB database, e.g. [IPinfo Lite](https://github.com/ipinfo/sample-database/tree/main/IPinfo%20Lite) — requires a free IPinfo account ([ipinfo.io](https://ipinfo.io/)). Tested with `ipinfo_lite.mmdb`.

## Usage

Run with no parameters to open the GUI:

```powershell
.\fast-traceroute.ps1
```

CLI examples:

```powershell
.\fast-traceroute.ps1 example.com
.\fast-traceroute.ps1 example.com -MaxHops 30 -TimeoutMs 1000 -Retries 2
.\fast-traceroute.ps1 example.com -ResolveNames
.\fast-traceroute.ps1 example.com -GeoInfo
.\fast-traceroute.ps1 example.com -GeoInfo -DbPath .\ipinfo_lite.mmdb -MmdbInspectPath .\mmdbinspect\mmdbinspect.exe
.\fast-traceroute.ps1 example.com -HybridTcp -Port 443
.\fast-traceroute.ps1 example.com -IPv4
```

When `-GeoInfo` is used without paths, the script looks for a `.mmdb` file and for `mmdbinspect` in the current directory and next to the script.

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `Target` | — | Hostname or IP address to trace. |
| `MaxHops` | `30` | Maximum TTL, 1–128. |
| `TimeoutMs` | `1000` | Timeout per burst in milliseconds, 50–60000. |
| `Retries` | `2` | Retries for hops with no answer, 0–5. |
| `ResolveNames` | off | Resolve responding addresses in parallel (DNS + NetBIOS). |
| `ResolveTimeoutMs` | `2000` | Time budget for reverse DNS, 500–60000. |
| `IPv4` / `IPv6` | auto | Force an address family; auto prefers IPv6. |
| `HybridTcp` | off | Use TCP probes plus ICMP for intermediate hops. |
| `Port` | `443` | Destination TCP port for hybrid mode, 1–65535. |
| `GeoInfo` | off | Add ASN, company and country columns. Aliases: `Geo`, `GeoLookup`, `IpInfo`, `CountryInfo`, `Country`, `Asn`. |
| `DbPath` | auto | Path to the MMDB file. Aliases: `Database`, `MmdbFile`, `MmdbPath`, `Mmdb`. |
| `MmdbInspectPath` | auto | Path to `mmdbinspect.exe`. Alias: `MmdbInspect`. |

## Output

Each hop has `Hop`, `Address`, `Status`, `RttMs` and `Method` (`Icmp` or `Tcp`). `Status` is `TtlExpired` for an intermediate router, `Success` for the destination, or a timeout/error value. `-ResolveNames` adds `Name`; `-GeoInfo` adds `ASN`, `Company Name` and `Country`. Unanswered hops show `*`.

The GUI shows three tries side by side (`Time 1`–`Time 3`) plus the same enrichment columns.

## How it works

1. Resolve the target (auto mode prefers IPv6, then falls back to IPv4).
2. Open one ICMP handle and fire one probe per TTL with its own event, all sharing a single timeout deadline.
3. Parse the replies that finished, retry hops with no answer, and stop early once the destination responds.
4. In the GUI, run three overlapping tries, then resolve names and GeoIP data in parallel while the grid updates.

## Hybrid TCP mode

Hybrid mode sends connect-based TCP probes with a TTL set per hop. A TCP reply from the target marks the last hop; intermediate hops are filled in by ordinary ICMP probes, because Windows does not deliver the ICMP TTL-expired replies generated by TCP probes to a normal user-mode socket. It is therefore not a full TCP SYN traceroute: no raw sockets, no packet-capture driver and no admin rights are required, and the result depends on what Winsock reports for each connect attempt.

## Credits

Inspired by [CountryTraceRoute](https://www.nirsoft.net/utils/country_traceroute.html) by Nir Sofer (NirSoft). GeoIP/ASN enrichment uses [mmdbinspect](https://github.com/maxmind/mmdbinspect) by MaxMind and an [IPinfo](https://ipinfo.io/) database.
