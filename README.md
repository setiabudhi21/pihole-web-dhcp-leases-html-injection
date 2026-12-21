# Pi-hole Web — Stored HTML injection in DHCP leases table

**Advisory:** [GHSA-g47g-4gqx-cmf6](https://github.com/pi-hole/web/security/advisories/GHSA-g47g-4gqx-cmf6)
**Severity:** Low 2.8 — CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N
**CWE:** CWE-79 (Improper Neutralization of Input During Web Page Generation)
**Affected:** Pi-hole Web <= 6.6.1 · **Fixed in:** [Web v6.6.2](https://github.com/pi-hole/web/releases/tag/v6.6.2)
**Tested on:** version 6.6.1 and master at commit `fb699c4e3fd6965d1c9a5253250d8a9b3c6f7a0e`
**Reported:** 28 November 2026 · **Published:** 20 December 2026,
reporter credit @setiabudhi21

## Summary

The DHCP leases table (Settings → DHCP) rendered the lease `name` field as
raw HTML. The column-specific renderer `renderHostnameCLID` returned the
value unescaped, and because DataTables applies the static `columns` array
*after* `columnDefs`, it silently overrode the table-wide
`columnDefs: { targets: "_all", render: $.fn.dataTable.render.text() }`
escaping that the same table sets up.

A local `pihole` user could plant one line in `/etc/pihole/dhcp.leases`
(the file is owned by the `pihole` user). The next time an administrator
opened Settings → DHCP, the planted HTML was rendered live in the admin's
browser. A planted line is wiped when FTL next rewrites `dhcp.leases` from
its in-memory leases, but the attacker can re-plant; the window is "until
the next DHCP lease event".

Stated honestly: this is stored **HTML injection**, not stored XSS with
script execution — the default Content-Security-Policy blocks inline script.
What still worked under the default CSP: `<meta http-equiv="refresh">`
redirects (phishing), `<style>` defacement/UI spoofing, and phishing links.

## Fix

The lease name is now escaped before rendering
([Web v6.6.2 release notes](https://github.com/pi-hole/web/releases/tag/v6.6.2)).

## Disclosure

Found during independent security research and reported privately to the
Pi-hole maintainers through GitHub Security Advisories on 28 November 2026.
The maintainer confirmed it, fixed it, and published the advisory on
20 December 2026 with reporter credit. Thanks to the Pi-hole team for the
fix.
