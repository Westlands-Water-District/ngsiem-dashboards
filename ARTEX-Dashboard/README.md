# ARTEX dashboard for CrowdStrike Next-Gen SIEM

Finds scanning, sign-ins, responses and endpoint activity linked to the ARTEX agentic attack framework, in first-party (Falcon) and third-party logs. It contains nothing specific to one organization.

## Install

1. **Upload the lookup first.** In Next-Gen SIEM, open the lookup files page and upload `artex_iocs.csv`. Keep that exact name, and make it available to the repository or view the dashboard searches (normally **All**).
2. **Import the dashboard.** On the dashboards page, create a new dashboard by importing `artex-dashboard.yaml`.
3. Set **Action** to Both, Blocked or Allowed. The default time range is one day.

If a widget says it cannot find `artex_iocs.csv`, the lookup is missing or was uploaded somewhere the dashboard cannot see.

## Keep the list fresh

The OTX feed changes daily. Export the pulse again as STIX, download the current ThreatDefence CSV, then run:

    python build_artex_iocs.py <new-export>.json threatdefence_iocs.csv

Upload the new `artex_iocs.csv` over the old one. The "Indicator list status" widget says Refresh when the feed is over 7 days past its date.

## Reading it

- **Red means allowed.** Work down from *Allowed*, *Outbound to ARTEX* and *Outbound responses*.
- A listed address is a lead, not proof. The lists include VPN exits, proxies and rented servers.
- **Blocked or allowed** is worked out from the action text, then the HTTP status, then the outcome field. HTTP 401, 403 and 429 count as blocked; other HTTP answers count as allowed, because your server replied.
- The behavior and endpoint sections do not need the list. Ordinary scanners, your own penetration tests and your own ARTEX research will also match there.
- UniFi logs with an empty `MAC=` lose their source address in the CrowdStrike parser. The dashboard reads it from the raw text instead.

## Files

| File | Purpose |
|---|---|
| `artex-dashboard.yaml` | The dashboard |
| `artex_iocs.csv` | Lookup the dashboard matches against |
| `build_artex_iocs.py` | Rebuilds the lookup |
| `fbi_iocs.csv` | Addresses and domain from the two FBI publications |
| `threatdefence_iocs.csv` | Copy of the ThreatDefence ARTEX indicators |

## Sources

- FBI PSA I-120526-PSA (5 December 2026)
- [FBI FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf)
- AlienVault OTX pulse "ARTEX - C2 IP/Domain Tracker"
- [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections), commit 2200180, MIT license (see `LICENSE-ThreatDefence.txt`). It credits CrowdStrike, Microsoft, Google, Cisco Talos, Datadog and others per indicator.

Legitimate services that ARTEX merely uses, such as model APIs and webhook.site, are left out of the lookup on purpose. The "Callback, tunnel and LLM services" widget covers them.
