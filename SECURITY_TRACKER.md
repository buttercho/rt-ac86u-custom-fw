# ASUS RT-AC86U (`386.14_2-sec2026.12`) Security Patch Tracker & Deduplication Ledger

> **Purpose:** Single source of truth for tracking pending, applied, mitigated, and non-applicable security updates for [`buttercho/rt-ac86u-custom-fw`](https://github.com/buttercho/rt-ac86u-custom-fw).
> - **For the User:** Update `Status` (`OPEN` → `APPLIED`), `Applied Commit`, and `Applied Date` as patches are merged and flashed.
> - **For AI Agents (Deduplication):** Before reporting new security updates, read **Section 1 (Pending / Tracked Items)** and **Section 2 (Applied / Mitigated / Not-Applicable Ledger)**. Never re-report any `Tracking ID`, `CVE`, or `Upstream Commit` already listed unless its status changed (e.g., an incomplete fix or a newly published regression). Assign new findings sequential IDs (`SEC-YYYY-NNN`) and update the **Last Audited** metadata below.

---

## Baseline Snapshot

| Field | Value |
| :--- | :--- |
| **Target Repo** | `buttercho/rt-ac86u-custom-fw` (`main`, `386.14_2-sec2026.12`) |
| **Base Firmware** | Asuswrt-Merlin `386.14_2` (`6a5df61aab6f3fa2dffc518994d42e4f2a27fb2b`) |
| **Pinned Merlin `3004.388` Sync** | `da266b3ee3` (`3004.388.13_2`, `2026-12-11`) |
| **Latest Upstream Merlin `3004.388` Release** | `3004.388.13_2` (`da266b3ee3`, `2026-12-11`) |
| **Last Audited & Patched Date** | `2026-12-13` |

### Status Legend
- `OPEN` — Verified vulnerability or security hardening gap not yet applied to `rt-ac86u-custom-fw`.
- `APPLIED` — Patched in `rt-ac86u-custom-fw` (record commit SHA & date).
- `MITIGATED` — Vulnerable component or code path is stripped/disabled at compile time.
- `NOT_AFFECTED` — Advisory applies only to other platforms/libraries/branches (e.g., Windows, mbedTLS, `nghttp2`/HTTP2, `3006.102`-only features).
- `DEFERRED` — Reviewed and intentionally deferred (non-security or OpenSSL-3-only bump).

---

## Executive Summary (As of `2026-12-13`)

| Priority | Severity | Open Items | Applied / Resolved This Cycle |
| :--- | :--- | :---: | :--- |
| **P0** | **High** | **0** | 4 P0 items applied (`SEC-2026-001`..`004`: Dropbear `2026.95`, 9 `dnsmasq` fixes, Linux `4.1` `CVE-2026-139281`, `httpd` XSS+CSRF); `SEC-2026-005` (`curl 8.18+`) deferred (requires OpenSSL `3.0.0+`; HTTP/2 `CVE-2026-92392` N/A) |
| **P1** | **Medium** | **0** | All 6 P1 items resolved (`SEC-2026-006`..`011`: OpenSSL 1.1 3 CVEs, OpenVPN `CVE-2026-142094`/`84790`, `wget` 6 CVEs, `miniupnpd` `2.3.12` secure-mode/malloc/PCP fixes, `expat 2.11.0`, `rc` killswitch N/A on `386.14_2`) |
| **P2** | **Low / Info** | **0** | `SEC-2026-012` (Dec 2026 CA bundle) & `SEC-2026-013` (`httpd` AiMesh JSON + `rc` `ipv6_dns2_x` crash) applied; `SEC-2026-014` (`zlib 1.4`, `SQLite 3.55.0`) deferred (non-security) |

---

## Section 1: Tracked Security Items (Ordered by Criticality)

### Quick Index

| ID | Priority | Severity | Component | Change | Key CVEs / Refs | Status |
| :--- | :---: | :---: | :--- | :--- | :--- | :---: |
| `SEC-2026-001` | P0 | **High (8.7)** | `dropbear` | `2026.94` → `2026.95` | `CVE-2026-146431` + 3 fixes | `APPLIED` (`2026-12-13`) |
| `SEC-2026-002` | P0 | **High** | `dnsmasq` | `2.93` → `3004.388.13_2` | `CNVD-C-2026-590208` + 8 commits | `APPLIED` (`2026-12-13`) |
| `SEC-2026-003` | P0 | **High (~7.5)** | `linux-4.1` (`nf_conntrack`) | 1-line surgical patch (`003`) | `CVE-2026-139281` | `APPLIED` (`2026-12-13`) |
| `SEC-2026-004` | P0 | **High** | `httpd` / WebUI | Patched in `002` | Stored XSS (UPnP/DHCP/SSID) + `jffsupload.cgi` CSRF | `APPLIED` (`2026-12-13`) |
| `SEC-2026-005` | P0 | **Low (mitigated)** | `curl` / `libcurl` | Retained `8.17.0` | `8.18.0+` requires OpenSSL `3.0.0+`; HTTP/2 (`CVE-2026-92392`), proxy, netrc, LDAP, TFTP disabled | `DEFERRED` (`2026-12-13`) |
| `SEC-2026-006` | P1 | **Medium–High** | `openssl-1.1` | `1.1.1w` → `3004.388.13_2` | `CVE-2026-84786`, `CVE-2026-107496`, `CVE-2026-107493` | `APPLIED` (`2026-12-13`) |
| `SEC-2026-007` | P1 | **Medium–High** | `openvpn` | `2.6.23` + surgical backports | `CVE-2026-142094`, `CVE-2026-84790` | `APPLIED` (`2026-12-13`) |
| `SEC-2026-008` | P1 | **Medium** | `wget` | `1.25.0` → `3004.388.13_2` | `CVE-2026-58469..58472`, `CVE-2026-15146`, `CVE-2021-31879` | `APPLIED` (`2026-12-13`) |
| `SEC-2026-009` | P1 | **Medium** | `miniupnpd` | `2.3.11` + `2.3.12` sec fixes | `DeletePortMappingRange` secure-mode, `malloc()`, IPv6 PCP | `APPLIED` (`2026-12-13`) |
| `SEC-2026-010` | P1 | **Medium** | `expat` | `2.10.0` → `2.11.0` | `CVE-2026-134703`, `CVE-2026-124317`, `CVE-2026-128241` | `APPLIED` (`2026-12-13`) |
| `SEC-2026-011` | P1 | **Medium** | `rc` (`rc.c`) | Audited `386.14_2` | `658b4fc7f4` (`3004.388`-only bug; `386.14_2` unaffected) | `NOT_AFFECTED` (`2026-12-13`) |
| `SEC-2026-012` | P2 | **Low** | `rom` (`ca-bundle.crt`) | Oct 2026 → Dec 2026 | `619c6745ae` (removes 2 more `emSign` CAs) | `APPLIED` (`2026-12-13`) |
| `SEC-2026-013` | P2 | **Low** | `httpd` / `rc` | Patched in `002` & `003` | `986c084141` (AiMesh JSON), `6cb8733f66` (`ipv6_dns2_x`) | `APPLIED` (`2026-12-13`) |
| `SEC-2026-014` | P2 | **Info** | `zlib` / `sqlite` | `1.3.2→1.4`, `3.54.1→3.55.0` | Non-security upstream releases | `DEFERRED` |

---

### Detailed Notes on December 2026 Remediations

- **`SEC-2026-001` (`dropbear 2026.95`):** Upgraded in `scripts/apply_backports.sh` via SHA-256-verified `dropbear-2026.95.tar.bz2`, preserving Merlin's `3004.388.13_2` customizations (`localoptions.h`, `sysoptions.h` `#ifndef` guards) and stripping the `3004.388`-only `asus_openssl_crypt()` call. Fixes `CVE-2026-146431` (CVSS 8.7 32-bit ARM ECDSA timing leak), `-c`/`-m` OOB read, `authorized_keys` permission regression, and Unix stream forward restriction.
- **`SEC-2026-002`, `006`, `008`, `012` (Merlin `3004.388.13_2` sync `da266b3ee3`):** Bumped `MERLIN_388_COMMIT` in `scripts/apply_backports.sh`, pulling 9 `dnsmasq` DNSSEC/heap/cache-poisoning fixes, 3 `openssl-1.1` CVE backports (`CVE-2026-84786`, `CVE-2026-107496`, `CVE-2026-107493`), 6 `wget` CVE backports (`CVE-2026-58469..58472`, `CVE-2026-15146`, `CVE-2021-31879`), and the Dec 2026 Mozilla `ca-bundle.crt`.
- **`SEC-2026-003` (`linux-4.1` `CVE-2026-139281`):** Patched `u8 prev_nhoff` → `int prev_nhoff` in `release/src-rt-5.02hnd/kernel/linux-4.1/net/ipv6/netfilter/nf_conntrack_reasm.c` (`patches/003-wanduck-rc-firewall-dnssec.patch`). Zero KABI/struct impact.
- **`SEC-2026-004` & `013` (`httpd` & `rc`):** Patched in `patches/002-shared-httpd-security.patch` (`jffsupload.cgi` `CHECK_REFERER`, `strip_lease_chars` on DHCP hostnames & UPnP descriptions in `data_arrays.c`, Wireless Log DHCP hostname & Repeater SSID escaping in `web-broadcom-am.c`, AiMesh JSON object check in `web.c`) and `patches/003-wanduck-rc-firewall-dnssec.patch` (`ipv6_dns2_x` NULL deref crash in `rc/services.c`).
- **`SEC-2026-005` (`curl 8.17.0` retained):** Upstream `curl 8.18.0+` enforces `OpenSSL >= 3.0.0` in `m4/curl-openssl.m4` (`AC_MSG_ERROR([OpenSSL 3.0.0 or upper required.])`), making `8.17.0` (synced from `3004.388.13_2`) the highest `curl 8.x` compatible with `openssl-1.1` (`1.1.1w`). Verified `release/src/router/Makefile` compiles `curl` without `nghttp2` (HTTP/2), `--disable-proxy`, `--disable-netrc`, `--disable-ldap`, `--disable-tftp`, `--disable-ntlm-wb`, making `CVE-2026-92392` (HTTP/2 upload UAF) and proxy/netrc/LDAP/TFTP CVEs `NOT_AFFECTED`. Deferred until OpenSSL 3.5 migration.
- **`SEC-2026-007` (`openvpn 2.6.23`):** Surgically backported `CVE-2026-142094` (`forward.c` drop UDP datagrams from unspecified source address) and `CVE-2026-84790` (`ssl_verify_openssl.c` reject embedded `\0` bytes in X.509 certificate subjects) in `scripts/apply_backports.sh`, preserving 100% `386.14_2` `libovpn`/WebUI compatibility.
- **`SEC-2026-009` (`miniupnpd`):** Surgically backported `miniupnpd 2.3.12` security fixes into `scripts/apply_backports.sh`: `DeletePortMappingRange` secure-mode IPv4 internal-address filtering & IPv6 refusal (`a25ef7c26a`, `468b1f5a58`), `ProcessHTTPPOST_upnphttp()` `malloc()` NULL guard (`5d6070259a`), and gating IPv6 PCP socket creation on `ENABLENATPMPMASK` (`8139ef1794`).
- **`SEC-2026-010` (`expat 2.11.0`):** Bumped `EXPAT_VERSION` to `2.11.0` in `scripts/apply_backports.sh` (fixes `CVE-2026-134703`, `CVE-2026-124317`, `CVE-2026-128241`).

---

## Section 2: Already Applied, Mitigated & Not-Applicable Baseline (Deduplication Ledger)

> **Agents:** Do **NOT** re-flag any item below unless a new regression or incomplete fix is published.

### 2.1 Applied in `rt-ac86u-custom-fw` (`386.14_2-sec2026`)

| Component | Applied Version / Patch | CVEs / Issues Covered | Status |
| :--- | :--- | :--- | :---: |
| **AiCloud 2.0 / CloudSync** | `001-target-strip-aicloud-bloat.patch` (`WEBDAV=n SMARTSYNCBASE=n`) | `CVE-2025-2492` (CVSS 9.2), `CVE-2026-84730`, removes `lighttpd-1.4.39`, `mod_aicloud_*.so`, `samba-3.5.8`, `pcre-8.31` | `MITIGATED` |
| **Legacy Daemons** | `001-target-strip-aicloud-bloat.patch` | Strips `tor`, `minidlna`, `netatalk`/`afpd`, `u2ec`/`lpd`, `modem`, `quagga` | `MITIGATED` |
| **`dropbear`** | `2026.95` (`apply_backports.sh`) | `CVE-2025-14282` (CVSS 9.8), `CVE-2026-146431` (CVSS 8.7), `-c`/`-m` OOB, `authorized_keys` perm, PQ `mlkem768` KEX | `APPLIED` |
| **`dnsmasq` + `nettle`** | `2.93` + `3.10.2` + KSK `38696` (`da266b3ee3`) | `union bigname`, `blockdata_expand()`, `CNVD-C-2026-590208`, `blockdata_read()` heap OOB, DNSSEC `to_wire()`/`prove_non_existence_nsec()`/NSEC3, Kaminsky ID leak | `APPLIED` |
| **`linux-4.1` (`nf_conntrack`)** | `003-wanduck-rc-firewall-dnssec.patch` | `CVE-2026-139281` (IPv6 fragmentation `u8 prev_nhoff` firewall bypass) | `APPLIED` |
| **`miniupnpd`** | `2.3.11` (`da266b3ee3`) + `2.3.12` sec backports | `CVE-2026-5720`, `CVE-2026-107159`, `pcp_allow_thirdparty=no`, `DeletePortMappingRange` secure-mode filter, `malloc()` guard, IPv6 PCP gate | `APPLIED` |
| **`openssl-1.1`** | `1.1.1w` + 23+ 2024–2026 CVE patches (`da266b3ee3`) | Pre-Dec-2026 CVEs + `CVE-2026-84786`, `CVE-2026-107496`, `CVE-2026-107493` | `APPLIED` |
| **`curl`** | `8.17.0` (`da266b3ee3`) | Cumulative `8.4.0 → 8.17.0` CVEs (latest OpenSSL `1.1.1w`-compatible release; `8.18.0+` requires OpenSSL 3.0+) | `APPLIED` |
| **`zlib`** | `1.3.2` (pinned tarball) | `CVE-2022-37434`, `CVE-2023-45853`, `CVE-2026-27171`, 7ASecurity audit | `APPLIED` |
| **`expat`** | `2.11.0` (pinned tarball + `/lib/public/libexpat.so`) | Expat `2.0.1 → 2.11.0` CVEs incl. `CVE-2026-134703`, `CVE-2026-124317`, `CVE-2026-128241` | `APPLIED` |
| **`sqlite`** | `3.54.1` amalgamation | SQLite pre-Dec-2026 CVEs | `APPLIED` |
| **`openvpn` + `libovpn`** | `2.6.23` + surgical backports + `>=2048`-bit DH | `CVE-2025-12106`, `CVE-2026-35058`, `CVE-2026-40215`, `CVE-2026-84732`, `CVE-2026-84471`, `CVE-2026-142094`, `CVE-2026-84790` | `APPLIED` |
| **`wget`** | `1.25.0` + 6 CVE backports (`da266b3ee3`) | `CVE-2024-10524`, `CVE-2021-31879`, `CVE-2026-15146`, `CVE-2026-58469..58472` | `APPLIED` |
| **`busybox 1.25.1`** | Surgical C patches in `apply_backports.sh` | `CVE-2026-88833` (`udhcpc` integer underflow), `CVE-2026-108119` (`tar` symlink/hardlink traversal & `O_NOFOLLOW`) | `APPLIED` |
| **`libxml2 2.10.4`** | Surgical C patch in `apply_backports.sh` | `CVE-2025-6021` (`xmlBuildQName` `size_t` overflow) | `APPLIED` |
| **`shared` & `httpd`** | `002-shared-httpd-security.patch` | `_eval()` `/tmp/share` PATH hijack, `fd2str()`, `do_ipsecupload_post`, `ej_bwdpi_*Stat`, `update_*.asp`, `SameSite=Lax`, `syscmd.sh`, Site Survey XSS, DHCP/UPnP/Wireless Log XSS, `jffsupload.cgi` CSRF, AiMesh JSON crash | `APPLIED` |
| **`inadyn` / `wanduck` / `rc`** | `003-wanduck-rc-firewall-dnssec.patch` | `inadyn` `popen()` injection, 12 `wanduck` bugs, `rc/usb.c` OOB, IPv6 DNS Director DoT, `ipv6_dns2_x` NULL crash | `APPLIED` |
| **`rom` CA Bundle** | Dec 2026 Mozilla bundle (`da266b3ee3`) | Removed `emSign ECC Root CA - G3` + 2 additional `emSign` signing keys | `APPLIED` |

### 2.2 Reviewed & Confirmed Not Applicable (`NOT_AFFECTED` / `MITIGATED`)

| CVE / Advisory | Component | Reason Not Applicable on `386.14_2-sec2026` | Status |
| :--- | :--- | :--- | :---: |
| `CVE-2026-84730` | ASUS AiCloud 2.0 | AiCloud (`WEBDAV=n SMARTSYNCBASE=n`) is completely stripped in `001-target-strip-aicloud-bloat.patch`. | `MITIGATED` |
| `CVE-2026-92392` | `curl` (HTTP/2 upload UAF) | RT-AC86U `curl/Makefile` builds without `nghttp2` (HTTP/2 disabled). | `NOT_AFFECTED` |
| `CVE-2026-135412` | OpenVPN `2.7.10` | mbedTLS-only TLS handshake bug; RT-AC86U builds OpenVPN against OpenSSL. | `NOT_AFFECTED` |
| `CVE-2026-121720`, `CVE-2026-84256` | OpenVPN `2.7.9` / `2.7.7` | Windows-only (`openvpnserv` / `CreateProcess` / `tapctl`). | `NOT_AFFECTED` |
| `CVE-2026-124335`, `124332`, `115528`, `111484`, `87866`, `82208`, `7009`, `CVE-2025-13034` | `curl` | Schannel / Apple SecTrust / wolfSSL / GnuTLS backends (RT-AC86U uses OpenSSL). | `NOT_AFFECTED` |
| `658b4fc7f4` (`SEC-2026-011`) | `rc/rc.c` (`add_multi_routes`) | `3004.388`-only bug; `386.14_2` `rc/rc.c` does not contain the unreachable `amvpn_set_kilswitch_rules_all()` block. | `NOT_AFFECTED` |
| `CVE-2026-124614`, `CVE-2026-16688` | ASUS `3.0.0.6_102` advisory (Dec 2026) | Applies to `3.0.0.6_102` branch; re-evaluate only if ASUS publishes shared `386`-applicable GPL details. | `NOT_AFFECTED` |
| Tor `0.4.9.17` | `tor` | Stripped at compile time (`TOR=n` in `001-target-strip-aicloud-bloat.patch`). | `MITIGATED` |

---

## Section 3: Maintenance & Update Log

### How to Update This Document
1. When applying a fix in `buttercho/rt-ac86u-custom-fw`:
   - Change its `Status` in Section 1 from `OPEN` to `APPLIED` and record the date/commit.
   - Update **Section 2.1 (Applied Ledger)** so future automated checks skip it cleanly.
   - Commit doc-only updates with `[skip ci]` in the commit message so GitHub Actions does not trigger a 60-minute firmware build.
2. When running a future security audit:
   - Check `RMerl/asuswrt-merlin.ng` (`3004.388` and `main`) commits since the **Pinned Merlin `3004.388` Sync** commit in the Baseline Snapshot.
   - Check upstream releases for `dropbear`, `curl`, `openvpn`, `miniupnpd`, `expat`, `zlib`, `sqlite`, `openssl-1.1`, `dnsmasq`, `wget`, and Linux `4.1` `netfilter`.
   - Deduplicate against all `Tracking ID`s and `CVE`s in Sections 1 & 2 before adding new `SEC-YYYY-NNN` entries.

### Audit History
| Date | Audited Commit | Auditor | Summary |
| :--- | :--- | :--- | :--- |
| `2026-12-13` | `bba0cad` | Antigravity | Initial post-`3004.388.13_2` audit: identified 13 open security items (5 P0 High, 6 P1 Medium, 2 P2 Low) + 1 deferred non-security bump; seeded deduplication ledger. |
| `2026-12-13` | *(Dec 2026 batch)* | Antigravity | Applied all 12 applicable security updates (`SEC-2026-001`..`010`, `012`, `013`), confirmed `SEC-2026-011` and `CVE-2026-92392` `NOT_AFFECTED`, verified Stage 1/2/3/5 locally. |
