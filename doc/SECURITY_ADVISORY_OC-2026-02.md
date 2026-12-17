# OnionCat: Information Disclosure by Out-of-Bounds Read

- **Advisory ID:** OC-2026-02
- **CVE:** pending
- **Severity:** medium
   * CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Published:** 2026-12-17

## Summary

OnionCat includes a DNS responder which is queried by remote OnionCats to improve usability with Tor's HSv3 services. This responder contains an incorrect 0-termination of a response buffer which may be triggered by an attacker. This will then return data from previous queries, i.e. the attacker may see the DNS response of the latest query.

## Affected Versions

- OnionCat `< 4.12.2`
- DNS was introduced in version `0.3.9`, hence, versions before are not vulnerable.

## Patched Versions

- Upgrade to **4.12.2** or later ([Github Commit f0df0b0](https://github.com/rahra/onioncat/commit/f0df0b023f9453ed3f5ab478c2ca9489135e36a8)).

## Workarounds / Mitigations

If all remote hosts are listed in the hosts file of OnionCat, the DNS responder may be disabled with option `-S`.

## Credits & Timeline

- **Discovered / Reported by:** HoYeon Kuk (GitHub: kukhoyeon)
- **Timeline:**
   * Reported: 2026-12-14
   * Patch published: 2026-12-17
   * Advisory published: 2026-12-17
- **Contact:** Bernhard R. Fischer <bf@abenteuerland.at>, PGP 9867 8E06 0630 07E4 A1F0 B9C5 9BD6 0166 8E24 F29D

