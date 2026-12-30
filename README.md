# Wazuh × Filescan.io Threat Intelligence Integration

Automated IOC synchronization from **Filescan.io** into **Wazuh CDB lists** with JSON log ingestion and Level 12 threat-hunting alerts.

> **Credit & Attribution:** Based on the article and original work by **Muhammad Moiz Ud Din Rafay**.

- **Date:** December 23, 2026
- **Sync Script:** `/root/filescan_wazuh_sync.py` (`chown root:wazuh`, `chmod 750`)
- **Env File:** `/etc/filescan-wazuh.env` (`chmod 600`, never commit real API keys or env files)
- **CDB Lists Dir:** `/var/ossec/etc/lists/filescan/`
- **Monitored JSON Log:** `/var/log/filescan.log`

---

## IOC Sync Summary (Dec 23, 2026)

- **Endpoint:** `https://www.filescan.io/api/threatintel/download-iocs`
- **Downloaded Size:** `148,559` bytes (`624` accepted rows, `616` unique IOCs, `0` rejected, `22` unsupported ignored: `registry=2`, `uids=20`)
- **Breakdown:** `266` URLs, `150` IPs, `144` hashes, `53` domains, `3` emails (`0` special hashes)
- **Post-Sync Action:** Validated CDB lists and automatically restarted `wazuh-manager`

---

## Key Paths & Files

| Item | Path / Detail |
| :--- | :--- |
| Sync Script | `/root/filescan_wazuh_sync.py` |
| API Key Env File | `/etc/filescan-wazuh.env` (`chmod 600`) |
| CDB Lists Directory | `/var/ossec/etc/lists/filescan/` |
| Log File | `/var/log/filescan.log` (`json`) |
| Custom Rules | `filescan_intel_rules.xml` |

---

## Validation & Alert Results

- **Rule `110110` (Level 12):** Alerted on malicious source IP `1.83.3.52` (`Xi'an, Shaanxi, China`) from `/var/log/filescan.log` with groups `filescan, threat_intelligence, filescan_ioc, network_ioc`.
- **FIM / Hash Rules (`110100`–`110104`):** Mapped against `etc/lists/filescan/filescan-hashes` for `syscheck` and generic hash fields.
