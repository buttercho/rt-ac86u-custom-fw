# ASUS RT-AC86U Hardened & Tuned Firmware (`386.14_2-sec2026`)

Self-contained patchset, dependency backport orchestrator, 5-stage fail-closed verification suite, and GitHub Actions CI build pipeline for the **ASUS RT-AC86U** (`BCM4906` Cortex-A53 / `94908HND`), built on `Asuswrt-Merlin 386.14_2` (`6a5df61aab6f3fa2dffc518994d42e4f2a27fb2b`).

## Branches & Approval Sets
- **`main` / `set1-baseline` (`v386.14_2-sec2026-set1`):** Approved **Set 1** security backports, CVE fixes, NVRAM/JFFS longevity protections, and ARMv8 Crypto/conntrack tuning (`patches/001..005`).
- **`set2-static-opt` (This Branch):** Set 1 **plus** all **29 Set 2 static-analysis CPU, RAM, memory-leak, UAF, and `BCM4906` SMP/IRQ/RPS optimizations** (`patches/006..009` + `wsdd2` `llmnr.c` OOM guard `A-11`, plus the OpenVPN `.c`/`.h`/`Makefile.am` + `autogen.sh` CI backport fix). Broadcom **`Runner` (`pktrunner`) and `Flow Cache` (`pktflow`/`fc`) remain 100% enabled** in both sets. Use `scripts/apply_backports.sh --set1-only` (or `apply_set2_optimizations: false` in `workflow_dispatch`) for A/B Set 1 comparison builds.

---

## What This Build Changes

### 1. Unused Attack-Surface & Bloat Stripping (`patches/001-target-strip-aicloud-bloat.patch`)
- Disables **`WEBDAV=n SMARTSYNCBASE=n`** (completely removing AiCloud 2.0 `lighttpd-1.4.39`, `mod_aicloud_*.so`, `samba-3.5.8`, and `pcre-8.31`, eliminating **`CVE-2025-2492`** CVSS 9.2 unauthenticated RCE/auth bypass).
- Disables unused legacy daemons **`TOR=n MEDIASRV=n TIMEMACHINE=n PRINTER=n MODEM=n QUAGGA=n`** (`tor`, `minidlna`, `netatalk`/`afpd`, `u2ec`/`lpd`, cellular dongle scripts, `zebra`/`ripd`), reclaiming `~9–11 MB` of NAND SquashFS/UBI space and `~15–20 MB` of idle RAM while keeping USB 3.0 storage (`SAMBA3="3.6.x"`, `NTFS`/`TFAT`/`HFS`) and `.local` mDNS (`MDNS=y` `avahi-daemon`).
- Strictly preserves `NATNL_AICLOUD=y NATNL_AIHOME=y BWDPI=y AMAS=y SW_HW_AUTH=y UUPLUGIN=y` at compile time so closed-source `httpd/prebuild/RT-AC86U/*.o` and `rc/prebuild/RT-AC86U/*.o` link with 100% symbol/ABI parity.

### 2. 2024–2026 Dependency Backports (`scripts/apply_backports.sh`)
- **Synced from Merlin `3004.388.13` (`5a50083681`):**
  - `dnsmasq 2.93` (+ `union bigname` `(MAXDNAME * 2) + 1` & `blockdata` fixes) + `nettle 3.10.2` + **IANA 2024 DNSSEC Root KSK (`38696`)**
  - `dropbear 2026.94` (fixes `CVE-2025-14282` CVSS 9.8 + post-quantum `mlkem768` KEX)
  - `miniupnpd 2.3.11` (`CVE-2026-5720`, `CVE-2026-107159` + `pcp_allow_thirdparty=no`)
  - `openssl-1.1` (`1.1.1w` + 20+ 2024–2026 CVE patches, zero `libcrypto.so.1.1` ABI risk)
  - `curl 8.17.0`, `wget 1.25.0` (`CVE-2024-10524`), `haveged 1.9.27`, `nano 7.2`, `libcap-ng 0.8.4`, `wsdd2`, `wireguard-tools`, and Oct 2026 Mozilla `ca-bundle.crt` (removes distrusted `emSign` root).
- **Cryptographically Pinned Upstream Tarballs (SONAME-Locked):**
  - `zlib 1.3.2` (`libz.so.1` — fixes `CVE-2022-37434`, `CVE-2023-45853`, `CVE-2026-27171`)
  - `expat 2.10.0` (`libexpat.so.1` + `/lib/public/libexpat.so` overwrite)
  - `sqlite 3.54.1` amalgamation (`libsqlite3.so.0`)
  - `openvpn 2.6.23` (`CVE-2025-12106`, `CVE-2026-35058`, `CVE-2026-40215`, preserving Merlin's `#ifdef ASUSWRT` VPN Director hooks)
- **Surgical C Backports:**
  - `busybox 1.25.1` `udhcpc` WAN DHCP integer underflow (`CVE-2026-88833`) & `tar` symlink traversal (`CVE-2026-108119`), `libxml2` `xmlBuildQName` (`CVE-2025-6021`), and `libovpn` `>= 2048`-bit DH enforcement.

### 3. Security, Hardware Longevity & BCM4906 Performance (`patches/002..005`)
- **`002-shared-httpd-security.patch`:** Removes `/tmp/share` PATH hijack in `_eval()`, fixes `fd2str()` `ssize_t`, `remove_dups()`, `set_crt_parsed()`, `is_valid_domainname()`, `do_ipsecupload_post` traversal, `validate_instance()` `wan0..wan10`, `ej_bwdpi_*Stat` injection, `update_*.asp` auth, non-blocking TLS peek, `HttpOnly; SameSite=Lax` cookie, `syscmd.sh` disablement, and Site Survey SSID XSS (`htmlEncode`).
- **`003-wanduck-rc-firewall-dnssec.patch`:** Fixes `inadyn` `popen()` shell injection, 12 `wanduck` memory/failover bugs, IANA 2024 DNSSEC KSK `38696`, `dnsmasq` `cache-size=4096`/`neg-ttl=60`, `pcp_allow_thirdparty`, `#ifdef RTCONFIG_IPV6` DNS Director DoT typo, and `rc/usb.c` `POOL_MOUNT_ROOT` OOB guards.
- **`004-ac86u-longevity-nvram-dcd-jffs.patch`:** Protects `128 KB` `/data/.kernel_nvram.setting` (`87.5%` headroom warning + `rstats` `*nvram` $\rightarrow$ `/jffs/` auto-migration), suppresses `dcd` `print-fatal-signals` log spam + gates `dcd` on `TM_EULA=1`, and cuts `/jffs/syslog.log` NAND wear by `30x` (`60s` $\rightarrow$ `30m`).
- **`005-bcm4906-perf-crypto-sysctl-makefile.patch`:** Enables 64-bit kernel `CONFIG_ARM64_CRYPTO=y` (`AES`, `GHASH/PMULL`, `SHA1/2`, `CRC32`; plus OpenSSL runtime `AT_HWCAP` AES/PMULL/SHA acceleration), `-march=armv8-a+crc -mtune=cortex-a53` on standalone daemons, `cpu_wait=1` idle SoC cooling (`-6 to -10 °C`), and `ct_max=65536` / RFC 5382 conntrack tuning while preserving `Runner` + `Flow Cache` `~940 Mbps` HW NAT.

### 4. Set 2 Static-Analysis CPU, Memory, Leak & BCM4906 SMP/RPS Optimizations (`patches/006..009`, `set2-static-opt` Branch)
- **`006-httpd-json-uaf-leaks-and-ej-perf.patch`:** Fixes `json-c` double-free/UAF and leak paths (`get_multifilter_info`, `get_client_detail_info` bitshifts `(1<<FLAG_*)` & 10-object SHM error cleanup, `ej_get_clientlist_*`, `get_basic_clientlist_info`), eliminates `find_hostname_by_mac()` stack/RODATA OOB `memset`, replaces `/tmp/output.txt` & `cat /proc/modules | grep pktrunner` shell forks with C `popen`/`/proc/modules` scanning, eliminates `O(N*M)` `unqstrstr()`, adds 8 KiB `setvbuf` on `.asp` reads, skips unnecessary JSON parsing on empty POSTs, and moves `httpd` `64 KB` stack/static-zero buffers to lazy `.bss` / `calloc`.
- **`007-shared-pids-fd2str-and-fd-leaks.patch`:** Rewrites `pids()` with a direct `comm`-first + `/proc/<pid>/cmdline` short-circuit scanner (`1x` `readdir` pass), upgrades `fd2str()` to `fstat` preallocation + geometric growth + `EINTR` retry, fixes `__set_iface_ps()` pointer arithmetic (`rx_mask[q]`, `nr_rx_mask == -1` TX-only underflow), and closes leaked sockets/FILE/DIR handles across `shared/` & `libdisk/`.
- **`008-rc-ddns-pthread-timers-and-daemons.patch`:** Caps `netool`/`rmd`/`linux_timer_ax`/`wlif_utils*` detached `pthread` stacks at `256 KiB` + fixes `vpopen()` zombie/FD leaks, adds NVRAM-overridable default-off controls for optional telemetry/asd (`enable_diag=0`, `aae_disable_force=1`, `asd_disable=1` gating both `start_asd()` and `init.c` `monitor_asd()`) while keeping `mdns_enable=1` enabled by default (opt-out via `nvram set mdns_enable=0`), batches WireGuard routing via `ip -force -batch`, optimizes `check_watchdog` / `erp_monitor` / `auto_firmware_check_merlin`, fixes `asus_ddns`/`rstats`/`cstats`/`route_exist`/`services.c` SQL leaks, and moves `adjust_merlin_config()` `64 KB` buffer off stack.
- **`009-bcm4906-smp-rps-vm-sqlite-ovpn.patch`:** Pins `bcmsw_rx` (`0x1`) & `skb_free_task` (`0x2`), balances PCIe WLAN IRQs (`1` / `2`) and programs direct sysfs software-fallback RPS/RFS (`rps_cpus=3`, `rps_flow_cnt=4096`, `rps_sock_flow_entries=32768`) across wired Runner/bridge interfaces (`br0`, `eth0`–`eth4`, leaving Wi-Fi `dhd` interfaces `eth5`/`eth6` on their dedicated `dhd` threads + split IRQs) without touching `pktrunner`/`pktflow`, pins `smbd` to Core 1, adds VM dirty-byte & `somaxconn=512`/`netdev_max_backlog=4096` sysctls, tunes SQLite 3.54.1 cache/tempstore, sets `sndbuf/rcvbuf 524288` + UDP `fast-io` on OpenVPN, and enables Samba 3.6 `getwd cache` / `max xmit`.

---

## 5-Stage Fail-Closed Automated Verification Pipeline (`tests/`)

1. **`tests/stage1_prebuild_gate.sh` (`check_blob_contracts.py` + `abi_asserts.c`):** Verifies zero-fuzz patch application, audits all **55** closed-source `.o` blobs (`httpd`, `rc`, `shared`) + Runner/Flow Cache preservation against our `target.mak` flags and C diffs, and runs cross-compiler soft-float / `struct nvram_tuple` / AArch64 crypto `_Static_assert`s.
2. **`tests/run_stage2_local_and_ci.sh` (`stage2_asan_unit_tests.c`):** Compiles & executes unit/fuzz tests under `GCC AddressSanitizer + UBSan`, `GCC -fanalyzer`, and `cppcheck`.
3. **`tests/stage3_rootfs_elf_ko_audit.py`:** Audits 100% of built ELF binaries/`.so` libraries (`DT_NEEDED` + transitive `UND` symbol closure, soft-float `0x5000200` vs 64-bit `ebtables`, `libexpat.so` parity, stripped-bloat absence) and 100% of `4.1.27` `.ko` kernel modules (`vermagic` + 64-bit `__versions` symbol CRCs against `Module.symvers`).
4. **`tests/stage4_qemu_smoke.sh`:** Runs the cross-compiled ARM/AArch64 binaries live under `qemu-arm-static -cpu cortex-a53` (`openssl`, `dnsmasq --test` with KSK `38696`, `dropbear`, `openvpn --genkey`, `sqlite3`, `curl`, `wget`, `miniupnpd`, `busybox`, `ebtables`, plus `node --check` on `.asp` JS).
5. **`tests/stage5_image_forensics.py`:** Confirms zero `*cferom*` files exist, validates `UBI#` PEB stride + `22–88 MiB` size margin + Broadcom `0x4908` `WFI_TAG` + `RT-AC86U` `addvtoken`, and emits `SHA256SUMS.txt` + `TEST_REPORT.md`.

---

## Quick Start: Build in GitHub Actions ($0.00) & Flash Safely

### Step 1 — Push to a New GitHub Repo & Trigger CI
```bash
git remote add origin https://github.com/<YOUR_GITHUB_USER>/rt-ac86u-custom-fw.git
git push -u origin main
```
Open **Actions -> Build & Verify RT-AC86U Custom Firmware** on GitHub (starts automatically on push or via **Run workflow**). Once Stages 1–5 pass (~45–65 min), download the `RT-AC86U-386.14_2-sec2026` artifact zip containing:
- `RT-AC86U_386.14_2_ubi.w`
- `SHA256SUMS.txt`
- `TEST_REPORT.md`
- `preflash_check_on_router.sh`

### Step 2 — Run Pre-Flash Health & Backup Check on Your Merlin RT-AC86U
1. Verify checksum on your PC: `sha256sum -c SHA256SUMS.txt`
2. Copy `preflash_check_on_router.sh` to your router over SSH and run it:
   ```bash
   scp preflash_check_on_router.sh admin@192.168.1.1:/tmp/
   ssh admin@192.168.1.1 "sh /tmp/preflash_check_on_router.sh"
   scp admin@192.168.1.1:/tmp/jffs_pre_upgrade.tar.gz admin@192.168.1.1:/tmp/nvram_pre_upgrade.cfg .
   ```
   *(If free RAM is below `180 MB`, reboot the router before uploading via WebUI so `httpd` has `4x` image buffer headroom.)*

### Step 3 — Upgrade Firmware from Asuswrt-Merlin
- **Via Merlin WebUI (Recommended):** Go to `Administration -> Firmware Upgrade`, select `RT-AC86U_386.14_2_ubi.w`, click **Upload**, and wait `3–5 minutes` without interrupting power.
- **Via SSH CLI (Alternative):**
  ```bash
  scp RT-AC86U_386.14_2_ubi.w admin@192.168.1.1:/tmp/fw.w
  ssh admin@192.168.1.1 "sha256sum /tmp/fw.w && /sbin/hnd-write /tmp/fw.w && reboot"
  ```

---

## Build, Fix & Verification Walkthrough (for User & Future Agents)

This section records every major root cause resolved during CI bring-up so future rebuilds and upgrades do not regress known `386.14_2` / `94908HND` / Ubuntu 24.04 runner pitfalls.

### 1. Resolved Build & Linking Issues
- **Dropbear `3004.388` `asus_openssl_crypt` Symbol (`scripts/apply_backports.sh`):** `dropbear/src/svr-authpasswd.c` synced from Merlin `3004.388` called `asus_openssl_crypt()`, a `3004.388`-only closed-source `spwenc.o` symbol absent from `386.14_2`. Removed the unused `crypt_buf` + fallback block so `svr_auth_password()` uses standard glibc `crypt()`, enforced with a fail-closed check in both `apply_backports.sh` and `tests/audit_build_graph.py`.
- **`dropbear`, `libcap-ng`, `expat` & 64-bit `libresolv.so.2` (`patches/005-bcm4906-perf-crypto-sysctl-makefile.patch`):**
  - Synced stripped `expat 2.10.0` `libexpat.so` into `$(BCM_FSBUILD_DIR)/public/lib/libexpat.so` in both `reinstall:` and `expat-2.0.1-install:`.
  - Updated `dropbear/config.h:` to use `-Wl,--as-needed` with conditional `-lptcsrv`, and added `--without-python --without-python3` to `libcap-ng/configure:`.
  - Installed 64-bit `aarch64` `libresolv.so.2` alongside `libnss_dns.so.2` so Stage 3 dynamic symbol closure passes for 64-bit HND utilities.
- **BusyBox 1.25.1 & `httpd`/`wsdd2` Pre-Flight Fixes:** Removed BusyBox >1.30 `ARCHIVE_EXTRACT_UNCONDITIONAL` from the 1.25.1 `tar` `S_IFLNK` guard; replaced out-of-loop `continue` in `httpd/web.c` StarHub guard; resolved OpenSSL 1.1 `TEST_skip` and 32-bit `-march` flags.

### 2. Stage 1–5 Verification & CI Pipeline Hardening
- **Stage 1 (`tests/stage1_prebuild_gate.sh`, `tests/stage1_syntax_preflight.py`, `tests/audit_build_graph.py`):** Added syntax pre-flights for `httpd`/`rc`, `wsdd2` (`-DASUSWRT -std=gnu99`), and `dropbear` `svr-authpasswd.c` (`-fsyntax-only -Werror=implicit-function-declaration` with `HAVE_STRUCT_*` glibc guards for `fake-rfc2553.h`); enforced `--without-python3`, `BCM_FSBUILD_DIR` `libexpat.so` sync, and zero `asus_openssl_crypt` references.
- **Stage 2 (`tests/run_stage2_local_and_ci.sh`):** Pinned `cppcheck --platform=unix32`, gated `llmnr` checks on Set 2, and validated all backported C logic under ASan + UBSan + GCC `-fanalyzer`.
- **Stage 3 (`tests/stage3_rootfs_elf_ko_audit.py`):** Switched `readelf` to `-d -D -Ws` so `sstrip`-stripped (`e_shnum=0`) binaries retain full dynamic symbol auditing; added `extract_elf_pt_load_digest()` (masking zeroed section headers) for `libexpat.so` parity; added `.rela__versions` relocation handling on AArch64 `.ko` modules; resolved `/usr/bwdpi` peer `.so` symbols; and allowlisted legitimate 64-bit HND kernel-facing utilities including `/sbin/ldconfig`.
- **Stage 4 (`tests/stage4_qemu_smoke.sh`):** Auto-selects supported 32-bit/64-bit QEMU ARM CPU models (preferring `-cpu max` for ARMv8-A+CRC), sets `OPENSSL_CONF=/dev/null` under QEMU to prevent host OpenSSL 3 provider config collisions, uses `openssl speed -evp aes-128-gcm` for OpenSSL 1.1, adds `/usr/lib` and `/usr/lib/ebtables` to `LD_PATHS_64`, and verifies `/rom/etc/ssl/certs/ca-certificates.crt` + `ca-bundle.crt`.
- **Stage 5 (`tests/stage5_image_forensics.py`):** Expanded `_ubi.w` size window to `22–88 MiB` for the RT-AC86U's `256 MB` NAND, supporting both pure-UBI and `bcmImageMaker --ubifs` (`JFFS2` `bootfs` + `BcmFsTag` + `UBI#` PEBs) layouts with full-image `RT-AC86U` token scan fallback.
- **CI Workflow (`.github/workflows/build-rt-ac86u.yml`):** Builds `fw-build:20.04` as a non-root user with `ccache` installed in a single Docker build step, surfaces Stage 1–5 bulleted errors and `make[N]: ***` failures as GitHub `::error::` annotations, harvests failures with `make -k` (`PROFILE=94908HND`, `BUILD_NAME=RT-AC86U`), audits `targets/94908HND/fs` (fallback `fs.install`), and automatically prunes old failed/non-`buttercho` workflow runs.

### 3. Local Pre-Flight Verification & Rebuild Guide (for Future Agents)
Run these checks locally before pushing any patch, backport, or test changes:
```bash
# 1. Verify backport definitions & patch hygiene (no full toolchain required)
./scripts/apply_backports.sh --check-only

# 2. Run Stage 1 pre-build gates (patch dry-run, closed-source blob contracts, ABI asserts, syntax preflight)
./tests/stage1_prebuild_gate.sh

# 3. Run Stage 2 ASan/UBSan/-fanalyzer/cppcheck + Stage 3 & Stage 5 self-tests
./tests/run_stage2_local_and_ci.sh
python3 ./tests/stage3_rootfs_elf_ko_audit.py --self-test
python3 ./tests/stage5_image_forensics.py --self-test
```

### 4. Git & CI Hygiene Rules for Contributors / Agents
- **Commit Author:** Always author/commit as `buttercho <1497613+buttercho@users.noreply.github.com>` with zero PII anywhere in the repository.
- **Docs-Only Commits:** Include `[skip ci]` in the commit subject when editing `README.md` only on `main` so GitHub Actions does not run an unnecessary 60-minute firmware build.
- **Protected Refs:** Never force-push or modify `set1-baseline` or tag `v386.14_2-sec2026-set1`.
