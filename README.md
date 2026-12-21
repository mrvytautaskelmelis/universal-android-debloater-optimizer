# Universal Android Debloater & Optimizer

**A modern, non-root desktop suite (Python + PyQt6 + ADB) for deep diagnostics, safe OEM debloating, hidden performance tuning, network/DNS optimization, security auditing, 1-click backup/restore, and Before/After PDF reporting across Xiaomi, Samsung, Huawei, and AOSP Android devices.**

---

## Why This Tool?
Modern Android skins (**HyperOS / MIUI**, **One UI**, **EMUI / MagicOS**) ship with background telemetry daemons, carrier ad-droppers, artificial refresh-rate locks, disabled ART runtime optimizations, and virtual RAM swap throttling that make even flagship phones feel sluggish or warm.

Instead of running blind copy-paste scripts, **Universal Android Debloater & Optimizer**:
1. **Auto-detects your exact phone** over USB/ADB (OEM, ROM/CSC region, Android SDK, SoC vendor, GPU driver, max display Hz, battery capacity & wear, RAM/swap state, and network latency).
2. **Protects your essentials automatically** (OS core, Photos/Camera/Gallery, Messaging, Banking/Wallets, Wearables, and user AI apps) via an interactive **Keep-Safe checklist** before making any change.
3. **Prompts to save a Restore Point** (settings, `device_config`, runtime props, AppOps, standby buckets, and installed package state) before running **any optimization**, with **1-Click Undo/Restore** anytime.
4. **Generates side-by-side Before & After PDF / Markdown / JSON reports** showing exact telemetry improvements.

---

## Main Features

### 1. Multi-Brand Auto-Detection & Guided ADB Setup
- Automatically identifies **Xiaomi / Redmi / POCO (HyperOS & MIUI)**, **Samsung Galaxy (One UI)**, **Huawei / Honor (EMUI & MagicOS)**, and generic AOSP devices.
- Supports switching between multiple connected phones simultaneously.
- Detects `unauthorized` or missing ADB connections and shows OEM-specific USB Debugging setup instructions.

### 2. Full Hardware, Battery & Performance Auto-Scan
- **Memory & Swap:** Live RAM available/total, swap/Memory Extension (`isExternalRamOn` / `ram_expand_size`) usage, and top RAM/CPU processes.
- **Battery Health:** Charge %, health status, temperature (°C), voltage (mV), learned/estimated mAh capacity vs. design capacity, and cycle count.
- **CPU, Display & Storage:** CPU load/usage/temp, active vs. maximum hardware refresh rate (`60 / 90 / 120 / 144 Hz`), `/data` storage breakdown, and actionable health advisories.

### 3. 1-Click Full Optimize + Keep-Safe Protection
- Opens an interactive **Keep-Safe & Pipeline Options** dialog before touching anything:
  - Keeps **Photos/Camera/Gallery**, **Messengers**, **Social apps**, **Banking & Mobile Wallets**, **AI Assistants**, **Wearables**, **Music Players**, and **Cloud/Browsers** safe.
  - Offers a **Save Restore Point (Yes / No / Cancel)** backup prompt before executing.
  - Guides you afterward with clear device-specific next steps (e.g., turning off Memory Extension / RAM Plus in Settings if swap > 0.5 GB, rebooting for ART GC/IORap, and generating a **Before & After PDF Report**).

### 4. Hidden Gems Discovery & GPU Stability Protection
Auto-probes hidden OS & OEM flags and highlights non-optimal settings:
- **Telemetry & Profiler Overhead Off:** `profcollect_native_boot/enabled=false`, `latency_tracker/enabled=false`, `interaction_jank_monitor/enabled=false`, `runtime_native_boot/disable_lock_profiling=true`.
- **ART & RAM Speed Gems:** `usap_pool_enabled=true` (pre-forked app pool), `use_compaction=true`, `enable_uffd_gc_2=true` (Userfaultfd Concurrent GC), `iorap_readahead_enable=true`, `cached_apps_freezer=enabled`.
- **GPU & MediaTek Mali Video Integrity Guard:** Enables `debug.hwui.render_dirty_regions=true` and `disable_window_blurs=1`. Automatically detects MediaTek Mali GPUs (`ro.hardware.vulkan=mali`) and enforces `debug.hwui.renderer=skiagl` + `latch_unsignaled=0` to prevent diagonal green video tearing in TikTok, Instagram, and Snapchat.
- **Xiaomi / HyperOS Gems:** `cloud_turbo_sched_enable` (V1, V2, SpeedTouch, CoreAppOptimizer, VIPTask, ThermalBreak), `miui_home_animation_rate=2`, `cloud_dexopt_downgrade_after_inactive_days=365`, `is_smart_fps=0`, `thermal_limit_refresh_rate=0`.
- **Samsung One UI Gems:** `sem_enhanced_cpu_responsiveness=1`, `restricted_device_performance=0,0`, LTPO `120 Hz` tuning, consent/telemetry opt-out (`dbsc_consent_*`, `samsung_errorlog_agree=0`).
- **Huawei / Honor EMUI & MagicOS Gems:** High refresh rate unlock, analytics/push-ad cleanup while protecting `AppGallery` and `Huawei ID`, `smart_power_save=0`.

### 5. Safe Debloater, Background Clamping & Package Restore
- Separates **Core Ads/Telemetry/OOBE Bloat** from **Optional OEM/Google Utilities** — never touches the Essential Safety Blacklist (or Meta's `com.facebook.aura` / Muse AI).
- Clamps heavy background hogs using AppOps while **keeping notifications active** for social apps (`Facebook`, `Instagram`, `TikTok`, `Messenger`).
- Includes 1-click **Package Restore** (`cmd package install-existing` + `pm enable --user 0`) and **Full Settings Restore Points**.

### 6. Wi-Fi, 5G & Private DNS Booster + Live Ping Test
- Disables always-on Wi-Fi/BLE background scan drain and Wi-Fi power-save throttling, improves OEM handoff stability (disables HyperOS LinkTurbo / Samsung Smart Wi-Fi switching drops), whitelists messaging apps in `netpolicy`, sets Private DNS (`dns.adguard-dns.com` or `one.one.one.one`), and benchmarks Router Gateway, `1.1.1.1`, and Private DNS latency live.

### 7. ARM64 Native Compilation & Storage TRIM
- Runs `pm trim-caches`, `sm fstrim`, full native ARM64 AOT compilation (`cmd package compile -m speed -f`) for core UI and daily apps, plus optional system-wide `bg-dexopt-job`.

### 8. Deep Security & Integrity Audit
- Scans installed packages and runtime settings for:
  - Known adware & silent OOBE droppers (`com.aura.oobe.*`, `com.ironsource.*`, `com.dti.*`, `com.miui.msa.global`, `com.samsung.android.rubin.app`, etc.)
  - Suspicious custom Private DNS hostnames
  - Third-party Accessibility Service holders
  - Unverified sideloaded APKs and elevated SMS / package-install permissions
  - `/data/local/tmp` executables/APK payloads and recent kernel/watchdog panic logs in `dropbox`

### 9. Before & After Comparison Reports
- Exports clean, structured **PDF** (via ReportLab), **Markdown**, and **JSON** comparison reports quantifying Before vs. After metrics, security findings, removed packages, and post-reboot steps.

---

## Project Architecture
```text
Universal Android Debloater & Optimizer/
├── app.py                     # Unified PyQt6 GUI & headless CLI entrypoint
├── Run_Android_Optimizer.bat  # Windows 1-click launcher
├── run.sh                     # macOS / Linux launcher
├── requirements.txt           # Python dependencies (PyQt6, reportlab)
├── assets/                    # Verified benchmark graphic
├── core/
│   ├── adb_client.py          # Cross-platform ADB discovery & safe shell runner
│   ├── catalogs.py            # Xiaomi, Samsung, Huawei, SoC & Safety Blacklist catalogs
│   ├── scanner.py             # Hardware, Battery, Network, Security & Hidden Gems scanner
│   ├── optimizer.py           # Debloat, Speed, GPU Mali guard, Network, Compile & .bat exporter
│   ├── backup_restore.py      # Restore Point capture & 1-click full settings rollback
│   └── report_generator.py    # Before/After PDF, Markdown & JSON report builder
└── ui/
    └── main_window.py         # Modern dark-mode PyQt6 dashboard & 1-Click workflow
```

---

## Quick Start

### Prerequisites
- **Python 3.10+**
- **Android SDK Platform Tools (`adb`)** available on `PATH` (or in standard Android SDK locations such as `%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe`)
- **USB Debugging** enabled on your Android phone

### Samsung Users on Windows (No USB Driver?)
If Windows does not see your Galaxy over USB:
- **Fastest (Zero USB Drivers Needed):** Enable **Developer options → Wireless debugging** on your Samsung (same Wi-Fi as your PC) and click **Wireless ADB** right inside the app to pair & connect over Wi-Fi.
- **Or via USB Cable:** Install the official **[Samsung Android USB Driver for Windows](https://developer.samsung.com/android-usb-driver)**, replug your cable, unlock the phone, and tap **Allow USB debugging** (the app automatically detects missing Samsung Windows drivers and offers direct buttons for both options).

### Installation & Launch
```bash
git clone https://github.com/sylvestermind/universal-android-debloater-optimizer.git
cd universal-android-debloater-optimizer
pip install -r requirements.txt
python app.py
```
On Windows, you can also double-click **`Run_Android_Optimizer.bat`**.

### Headless CLI Usage
```bash
# Read-only hardware, bloat, security & hidden gems scan
python app.py --cli --scan-only

# Full optimization + PDF & Markdown comparison reports
python app.py --cli --optimize --pdf --dns dns.adguard-dns.com
```

---

## Verified Real-Device Benchmarks (Before vs. After)

All metrics below were measured directly on real hardware over non-root ADB (`/proc/meminfo`, `dumpsys meminfo`, `top`, `dumpsys SurfaceFlinger`, `df /data`, `pm list packages`, and thermal zones) before optimization vs. settled post-reboot state.

![Verified Non-Root ADB Optimization Benchmarks](assets/verified_benchmarks.png)

### 1. Xiaomi 13T (`2306EPN60G` / MediaTek Dimensity 8200-Ultra • HyperOS 2.0 / Android 15)

| Metric | Before | After Optimization + Reboot | Net Improvement |
|---|---|---|---|
| **Display Refresh Rate** | `60 Hz` capped (`peak=60`, `miui=60`, `user=60`) | **`120–144 Hz` floor** (`min=120.0`, `peak=144.0`) | **`+140%` smoothness** |
| **Available RAM (`/proc/meminfo`)** | `1.5 GB` avail (`162 MB` free of `7.3 GB`) | **`3.55–4.0 GB` avail** (`2,935 MB` free) | **`+167%` peak headroom** |
| **Memory Extension & Swap** | `ExtRAM ON` (`4,417 MB / 6,143 MB` used) | **`ExtRAM OFF`** (`1,217–1,298 MB` swap) | **`-71%` swap overhead** |
| **Internal Storage (`/data 225 GB`)** | `87 GB` used / `138 GB` free (`39%`) | **`72 GB` used / `153 GB` free (`32%`)** | **`+15 GB` freed** (0 photos touched) |
| **Idle CPU & Running Load** | `30.4%` busy (`557/800` idle), Load `18.47` | **`1` running task idle**, profilers disabled | Massive background CPU drop |
| **Bloat, Ads & Network** | `49` core + `Aura` + `DuraSpeed` + `MiSight`, `Wi-Fi PS 120` | **`56` pkgs removed/disabled (`0` core)**, AdGuard DNS, `Wi-Fi PS 0` | System-wide ads & trackers eliminated |

### 2. Samsung Galaxy S24 (`SM-S921B` / Exynos 2400 • One UI 7.0 / Android 15)

| Metric | Before | After Optimization + Reboot | Net Improvement |
|---|---|---|---|
| **Display Refresh Rate** | `10–60 Hz` capped (`refresh_rate_mode=0`) | **`24–120 Hz` LTPO** (`refresh_rate_mode=1`, `peak=120.0`) | **`+100%` (2× smoother)** |
| **Available RAM (`/proc/meminfo`)** | `2.1 GB` avail (`315 MB` free of `7.1 GB`) | **`3.4 GB` avail** (`997 MB` free + `~3.2 GB` cache) | **`+62%` settled headroom** |
| **RAM Plus & Swap** | `4,096 MB` RAM Plus (`3,541 MB` stuffed) | **`0 MB` RAM Plus**, Swap `1,141 MB / 3,071 MB` | **`-2.4 GB` swapped memory** |
| **Internal Storage (`/data`)** | `80 GB` used / `25 GB` free (`76%`) | **`56 GB` used / `48 GB` free (`54%`)** | **`+23 GB` freed** (`+92%` free space) |
| **Idle CPU Usage (`top`)** | `5.2%` busy (`94.8%` idle, `12` running tasks) | **`~2.3%` busy** (`97.7%` idle, `2–3` running tasks) | **`-56%` idle CPU drain** |
| **Throttling, Bloat & AOT** | Light throttle `1,1`, `GOS` active, `85` bloat pkgs | Light throttle **`0,0`**, `GOS` disabled, **`85` removed (`0` core left)**, `15` core apps `-m speed`, `AP 38.1°C` | Sustained unthrottled flagship speed |

### 3. Redmi Note 13 Pro+ 5G (`23090RA98G` / Dimensity 7200-Ultra • HyperOS 2.0 / Android 15)

| Metric | Before | After Optimization + Reboot | Net Improvement |
|---|---|---|---|
| **Display & Mali GPU Guard** | `60.0 Hz` cap, blurs ON, `0.5x` scales | **`120.0 Hz` active**, blurs OFF, `0.25x`, **`SkiaGL` (`latch=0`)** | Eliminates MediaTek Mali diagonal video tearing |
| **RAM & ZRAM (`dumpsys meminfo`)** | `6.64 GB` used / `1.85 GB` ZRAM (`ExtRAM=1`) | **`5.33 GB` used** (`-1.31 GB`), ZRAM **`~825 MB`** (`ExtRAM=0`) | **`-57%` swap pressure**, `+1.75 GB` free+cache |
| **Internal Storage (`/data 464 GB`)** | `197 GB` used (`266 GB` free, `43%`) | **`148 GB` used (`315 GB` free, `33%`)** | **`+49 GB` freed total** |
| **Thermal Headroom (`4m` settled)** | CPU/GPU `50.3–55.3 °C`, Skin `41.0 °C`, Batt `35.9 °C` | **CPU `43.2 °C`**, **Skin `35.2 °C`**, **Batt `32.3 °C`** | **`7–12 °C` cooler SoC** / `5.8 °C` cooler skin |
| **Wi-Fi & DNS Latency** | `11.99 ms` gateway, `41.78 ms` DNS, ~20% Tx retries | **`2.77–8.67 ms` gateway**, **`4.05 ms` DNS**, `0%` ICMP loss | **`10×` faster DNS**, `Wi-Fi PS 0`, `tcp_rwnd=60` |
| **Bloat & Background Daemons** | `57+` bloat/logger pkgs running (`103%` background loop) | **`0` bloat daemons running**, heavy apps clamped (`~5%` idle) | Zero background telemetry churn |

### 4. Redmi Note 13 Pro (`23117RA68G` / Helio G99-Ultra • HyperOS 3 / Android 16)

| Metric | Before | After Optimization + Reboot | Net Improvement |
|---|---|---|---|
| **Display & Launcher Frame Time** | `60 Hz` capped (Power-Saver ON) | **`120.00 Hz` locked** (`5 ms` CPU / `2 ms` GPU, `0.84%` jank) | **`+100%` smoothness**, inside `8.33 ms` budget |
| **Available RAM (`/proc/meminfo`)** | `2.89 GB` avail (`109 MB` free) | **`4.35 GB` avail** (`6.77 GB` Free Pool / `3.87 GB` used) | **`+50.5%` (`+1.46 GB`)** ready RAM |
| **Memory Extension & Swap** | `isExternalRamOn=1` (`3,185 MB` swap) | **`isExternalRamOn=0`** (`1,236 MB` swap / `330 MB` RAM) | **`-61%` swap pressure** |
| **Idle CPU Usage (`top`)** | `11.9%` busy (`705/800` idle) | **`4.4%` busy** (`765/800` idle) | **`-63%` background CPU drain** |
| **Internal Storage (`/data`)** | `42–43 GB` used / `184–185 GB` free | **`35 GB` used / `192 GB` free (`16%`)** | **`+7 to +8 GB` freed** |
| **Bloat, Ads & RT Thermals** | `50` core + `11` ODM/interconnect + `43–45°C` RT limit | **`68` pkgs disabled/removed (`0` returned)**, RT throttle OFF, AdGuard DNS | Instant transitions & zero bloat post-reboot |

---

## Disclaimer
All modifications run over standard, non-root ADB (`pm uninstall --user 0`, `pm disable-user`, `settings`, `device_config`, `appops`). Removing user-0 system packages does **not** touch `/system` and is reversible via **Restore Settings** or `cmd package install-existing <package>`. Always create a **Restore Point** when prompted before making changes.

## License
MIT License — see [LICENSE](LICENSE).
