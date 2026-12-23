# Attest
Attest is a package of ITGC PowerShell and Power Query (M) scripts designed to check basic Windows and Active Directory controls.
Each run writes SHA-256 hashes and a UTC log.

## Quick start

Open the desktop UI:

```powershell
.\Gui.ps1
```

OR run from the command line:

```powershell
$bundle = .\Attest.ps1 -OutputRoot 'C:\AuditEvidence' -EngagementRef 'REVIEW-2026'
.\Verify.ps1 -BundlePath $bundle.BundlePath -ExpectedManifestSha256 $bundle.ManifestSha256
```

PowerShell needs to be run as Administrator to check Windows audit policy (`auditpol`) or the Security event log. Without elevation, both are skipped and marked `NOT_COLLECTED` in `manifest.json`.

## What's in a bundle

Each run writes a new timestamped folder with:
- `artifacts/*.csv` -- directory users, admin groups, and password policies (via `.NET` LDAP, no RSAT required); local users, admins, password policy, and audit policy; and Security log account/group change events (`1102`, `4720`, `4722`, `4725`, `4726`, `4728`, `4729`, `4732`, `4733`, `4756`, `4757`) with log retention coverage.
- `audit-trail.jsonl` -- UTC log where each line hashes the previous entry's hash.
- `manifest.json` and `SHA256SUMS.txt` -- file sizes, row counts, and SHA-256 hashes. Keep `ManifestSha256` outside the bundle folder if you want `Verify.ps1` to catch a full-folder rewrite.

The **Review** tab flags weak password settings, dormant accounts, and unexpected admins against a customizable baseline; it also allows you to edit/save finding notes to CSV, upload a terminated-users CSV against collected accounts, and exports an admin access list with blank review columns. The `.pq` files in `powerquery/` load the same bundle into Excel or Power BI.

For Intune, ConfigMgr, RMMs, or scheduled jobs, use `-SummaryOnly` to print a single JSON line (capped under 1,000 characters), and `-DaysBack` as shorthand for the lookback window:

```powershell
.\Attest.ps1 -OutputRoot '.\output' -DaysBack 30 -SummaryOnly
.\Verify.ps1 -BundlePath '.\output\REVIEW-2026_...' -SummaryOnly
```

`Attest.ps1` exit codes: `0` pass, `1` findings, `2` partial/skipped sources, `3` error (`Verify.ps1`: `0` verified, `1` failed, `2` error). If launched from 32-bit PowerShell, `Attest.ps1` automatically relaunches itself in 64-bit via `Sysnative`.

## Tests

```powershell
Invoke-Pester -Path .\tests
```

## AV / EDR False Positives

Because Attest is an unsigned PowerShell script that enumerates local and Active Directory accounts, queries the Security event log, and runs `auditpol`, it can look similar to reconnaissance scripts and may trigger AMSI or behavioral alerts in some AV/EDR tools.
  

## Limitations

- Tested locally on Windows 11 (PowerShell 5.1), Pester, and using a Windows 2022 Server VM provisioned with [AutomatedLab](https://github.com/AutomatedLab/AutomatedLab); the directory LDAP collector has NOT been tested against a live multi-domain forest yet.
- Non-elevated runs skip `auditpol` and the Security event log.
- Entra ID / Microsoft 365 is NOT supported yet.
- AD `lastLogonTimestamp` lags by roughly 9 to 14 days by design (Active Directory only replicates it periodically to cut down on domain controller traffic; I am currently searching for an alternative).

## Credits =)

- The **Sage** theme in `Gui.ps1` is loosely inspired by [Typomagical for Obsidian](https://github.com/hungsu/typomagical-obsidian) by Hung-Su Nguyen. 
- Tested using [Pester](https://pester.dev/), and [AutomatedLab](https://github.com/AutomatedLab/AutomatedLab) + [BadBlood](https://github.com/davidprowe/BadBlood).