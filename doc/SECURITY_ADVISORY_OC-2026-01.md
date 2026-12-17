# OnionCat: Remote Denial of Service

- **Advisory ID:** OC-2026-01
- **CVE:** pending
- **Severity:**
   * high
   * CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
- **Published:** 2026-12-17

## Summary

The code receiving data from remote OnionCat peers contain a write beyond buffer end condition if OnionCat is configured to use a TAP network interface (option -p). Depending on how OnionCat was compiled this terminates the process. Under some circumstances this might be used for RCE.

## Affected Versions

- OnionCat `< 4.12.0`

The default setting of OnionCat for all Unix-like OSes (Linux, *BSD, MacOS) is to use a TUN network adapter and not a TAP. The TUN code path is not vulnerable.

Windows supports only TAP devices, hence, all Windows versions are affected.

## Patched Versions

- Upgrade to **4.12.0** or later ([Github Commit 210fd12](https://github.com/rahra/onioncat/commit/210fd12f9a5d66528b35aee0a8d1fbc31db58ddb)).

## Workarounds / Mitigations

As described above the TUN code path is not vulnerable. If OnionCat is used in TAP mode switch to the TUN mode instead.

## Credits & Timeline

- **Discovered / Reported by:** Deus Rex research Cyrex <research@deusrex.ai>
- **Timeline:**
   * Reported: 2026-10-22
   * Patch published: 2026-11-14
   * Advisory published: 2026-12-17
- **Contact:** Bernhard R. Fischer <bf@abenteuerland.at>, PGP 9867 8E06 0630 07E4 A1F0 B9C5 9BD6 0166 8E24 F29D

