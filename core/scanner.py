"""Deep system, hardware, battery health, network, bloat, and security scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Dict, List, Optional, Set, Tuple

from .adb_client import AdbClient
from .catalogs import (
    BACKGROUND_HOG_KEEP_NOTIFS,
    BACKGROUND_HOG_STRICT,
    KEY_COMPILE_CANDIDATES,
    KNOWN_ADWARE_PACKAGES,
    detect_oem_family,
    get_bloat_catalog,
    get_optional_catalog,
)


SAFE_PRIVATE_DNS_HOSTS: Set[str] = {
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "dns.google",
    "dns.quad9.net",
    "security.cloudflare-dns.com",
    "family.cloudflare-dns.com",
}


@dataclass
class SecurityFinding:
    severity: str  # HIGH, MEDIUM, INFO
    category: str
    target: str
    detail: str
    actionable_pkg: Optional[str] = None


@dataclass
class HiddenGem:
    name: str
    category: str  # Scheduler | ART/CPU | GPU/Display | Telemetry-Off | Network
    key: str
    current_value: str
    recommended_value: str
    description: str
    apply_cmd: str
    already_optimal: bool = False


@dataclass
class DeviceSnapshot:
    timestamp: str
    serial: str
    oem_family: str
    manufacturer: str
    brand: str
    market_name: str
    model: str
    codename: str
    rom_region: str
    android_version: str
    sdk_version: int
    ui_version: str
    chipset_family: str
    hardware_raw: str
    vulkan_driver: str
    supports_vulkan: bool
    is_mediatek_mali: bool
    bootloader_locked: bool

    # Memory & Storage
    ram_total_gb: float
    ram_avail_gb: float
    ram_free_mb: int
    swap_total_gb: float
    swap_used_gb: float
    ext_ram_flag: str
    storage_size: str
    storage_used: str
    storage_avail: str
    storage_pct: str

    # Battery & Thermals & CPU
    battery_level: int
    battery_health_label: str
    battery_temp_c: float
    battery_voltage_mv: int
    battery_design_mah: int
    battery_learned_mah: int
    battery_health_pct: float
    battery_cycles: str
    cpu_load_avg: str
    cpu_usage_pct: float
    cpu_temp_c: float

    # Display & Rendering & Runtime Tweaks
    max_refresh_rate: int
    cur_refresh_rate: int
    hwui_renderer: str
    latch_unsignaled: str
    cached_apps_freezer: str
    uffd_gc: str
    iorap: str
    animations_scale: str
    window_blurs_disabled: str

    # Network & Latency
    private_dns_mode: str
    private_dns_specifier: str
    wifi_connected: bool
    wifi_rssi: str
    wifi_link_speed: str
    wifi_freq: str
    wifi_power_save: str
    gateway_ping_ms: str
    dns_1111_ping_ms: str
    private_dns_ping_ms: str

    # Packages, Compilation & Security
    installed_packages: Set[str] = field(default_factory=set)
    core_bloat: List[str] = field(default_factory=list)
    optional_bloat: List[str] = field(default_factory=list)
    uncompiled_key_apps: Dict[str, str] = field(default_factory=dict)
    background_hogs_keep_notif: List[str] = field(default_factory=list)
    background_hogs_strict: List[str] = field(default_factory=list)
    top_processes: List[str] = field(default_factory=list)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    hidden_gems: List[HiddenGem] = field(default_factory=list)
    advisories: List[str] = field(default_factory=list)

    @property
    def private_dns_display(self) -> str:
        if self.private_dns_mode == "hostname" and self.private_dns_specifier:
            return f"{self.private_dns_mode}:{self.private_dns_specifier}"
        return self.private_dns_mode or "automatic"

    @property
    def storage_summary(self) -> str:
        return f"{self.storage_used} / {self.storage_size} ({self.storage_avail} free, {self.storage_pct})"


_PROBE_SCRIPT = r"""
echo "MFR=$(getprop ro.product.manufacturer)"
echo "BRAND=$(getprop ro.product.brand)"
echo "MARKET=$(getprop ro.product.marketname)"
echo "MODEL=$(getprop ro.product.model)"
echo "DEVICE=$(getprop ro.product.device)"
echo "REGION=$(getprop ro.miui.region)"
echo "CSC=$(getprop ro.csc.sales_code)"
echo "MOD_DEVICE=$(getprop ro.product.mod_device)"
echo "ANDROID=$(getprop ro.build.version.release)"
echo "SDK=$(getprop ro.build.version.sdk)"
echo "MIUI_VER=$(getprop ro.miui.ui.version.name)"
echo "HYPEROS=$(getprop ro.mi.os.version.name)"
echo "ONEUI=$(getprop ro.build.version.oneui)"
echo "EMUI=$(getprop ro.build.version.emui)"
echo "MAGIC=$(getprop ro.build.version.magic)"
echo "HARDWARE=$(getprop ro.hardware)"
echo "PLATFORM=$(getprop ro.board.platform)"
echo "CHIPNAME=$(getprop ro.hardware.chipname)"
echo "VULKAN=$(getprop ro.hardware.vulkan)"
echo "LOCKED=$(getprop ro.boot.flash.locked)"

echo "MEM_TOTAL_KB=$(grep -m1 MemTotal /proc/meminfo | awk '{print $2}')"
echo "MEM_AVAIL_KB=$(grep -m1 MemAvailable /proc/meminfo | awk '{print $2}')"
echo "MEM_FREE_KB=$(grep -m1 MemFree /proc/meminfo | awk '{print $2}')"
echo "SWAP_TOTAL_KB=$(grep -m1 SwapTotal /proc/meminfo | awk '{print $2}')"
echo "SWAP_FREE_KB=$(grep -m1 SwapFree /proc/meminfo | awk '{print $2}')"
echo "STORAGE=$(df -h /data | tail -n 1 | awk '{print $2 "|" $3 "|" $4 "|" $5}')"

echo "EXT_RAM_MIUI=$(settings get global isExternalRamOn)"
echo "EXT_RAM_SIZE=$(settings get global ram_expand_size)"
echo "MAX_FPS=$(dumpsys display | grep -oE 'fps=[0-9]+(\.[0-9]+)?' | cut -d= -f2 | awk '{printf "%.0f\n", $1}' | sort -nr | head -n 1)"
echo "CUR_FPS=$(dumpsys display | grep -m1 -oE 'mActiveRenderFrameRate=[0-9]+(\.[0-9]+)?' | cut -d= -f2 | awk '{printf "%.0f", $1}')"
echo "HWUI_RENDERER=$(getprop debug.hwui.renderer)"
echo "LATCH_UNSIG=$(getprop debug.sf.latch_unsignaled)"
echo "FREEZER=$(settings get global cached_apps_freezer)"
echo "UFFD=$(device_config get runtime_native_boot enable_uffd_gc_2)"
echo "IORAP=$(device_config get runtime_native_boot iorap_readahead_enable)"
echo "ANIM_WIN=$(settings get global window_animation_scale)"
echo "BLUR_OFF=$(settings get global disable_window_blurs)"

echo "DNS_MODE=$(settings get global private_dns_mode)"
echo "DNS_HOST=$(settings get global private_dns_specifier)"
echo "WIFI_PS=$(settings get global wifi_power_save)"

echo "LOAD=$(cat /proc/loadavg | awk '{print $1 " " $2 " " $3}')"
echo "GEM_PROF=$(device_config get profcollect_native_boot enabled)"
echo "GEM_LAT=$(device_config get latency_tracker enabled)"
echo "GEM_JANK=$(device_config get interaction_jank_monitor enabled)"
echo "GEM_LOCKPROF=$(device_config get runtime_native_boot disable_lock_profiling)"
echo "GEM_USAP=$(device_config get runtime_native_boot usap_pool_enabled)"
echo "GEM_COMPACT=$(device_config get activity_manager use_compaction)"
echo "GEM_DIRTY=$(getprop debug.hwui.render_dirty_regions)"
echo "GEM_TURBO1=$(settings get system cloud_turbo_sched_enable)"
echo "GEM_TURBO2=$(settings get system cloud_turbo_sched_enable_v2)"
echo "GEM_TURBO_TOUCH=$(settings get system cloud_turbo_sched_enable_speed_touch)"
echo "GEM_TURBO_VIP=$(settings get system cloud_turbo_sched_enable_viptask_balance)"
echo "GEM_TURBO_THERM=$(settings get system cloud_turbo_sched_thermal_break_enable)"
echo "GEM_HOME_RATE=$(settings get system miui_home_animation_rate)"
echo "GEM_DEXOPT_DAYS=$(settings get system cloud_dexopt_downgrade_after_inactive_days)"
echo "GEM_ENH_CPU=$(settings get global sem_enhanced_cpu_responsiveness)"
echo "GEM_DOLBYVPP=$(getprop debug.mtk.video.dolbyvpp.featureon)"
echo "GEM_HDRDIM=$(getprop persist.sys.hdr_dimmer_for_video_supported)"
echo "GEM_SF_BACKP=$(getprop debug.sf.disable_backpressure)"
echo "GEM_SF_IDLE=$(getprop debug.sf.set_idle_timer_ms)"
echo "BAT_LEVEL=$(dumpsys battery | grep -m1 'level:' | awk '{print $2}')"
echo "BAT_HEALTH=$(dumpsys battery | grep -m1 'health:' | awk '{print $2}')"
echo "BAT_TEMP=$(dumpsys battery | grep -m1 'temperature:' | awk '{print $2}')"
echo "BAT_VOLT=$(dumpsys battery | grep -m1 '  voltage:' | awk '{print $2}')"
echo "BAT_DESIGN=$(dumpsys battery | grep -m1 'Charge counter:' | awk '{print $3}')"
echo "BAT_LEARNED=$(dumpsys batterystats | grep -m1 -oE 'Last learned battery capacity: [0-9]+' | awk '{print $5}')"
echo "BAT_EST=$(dumpsys batterystats | grep -m1 -oE 'Estimated battery capacity: [0-9]+' | awk '{print $4}')"
echo "BAT_CYCLES=$(cat /sys/class/power_supply/bms/cycle_count 2>/dev/null || cat /sys/class/power_supply/battery/cycle_count 2>/dev/null || echo 'N/A')"
echo "CPU_TEMP=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo '0')"
echo "CPU_IDLE=$(top -b -n 1 | grep -m1 -E '%cpu|%Cpu' || true)"

echo "===WIFI_START==="
cmd wifi status 2>/dev/null | grep -E "Wifi is|RSSI:|Link speed:|Frequency:" | head -n 6
echo "===WIFI_END==="

gw=$(ip route get 1.1.1.1 2>/dev/null | grep -oE "via [^ ]+" | awk '{print $2}')
if [ -n "$gw" ]; then
  echo "PING_GW=$(ping -c 4 -W 1 "$gw" 2>&1 | tail -n 1)"
fi
echo "PING_1111=$(ping -c 4 -W 1 1.1.1.1 2>&1 | tail -n 1)"
dns=$(settings get global private_dns_specifier)
if [ -n "$dns" ] && [ "$dns" != "null" ]; then
  echo "PING_DNS=$(ping -c 4 -W 1 "$dns" 2>&1 | tail -n 1)"
fi

echo "===PROCS_START==="
ps -A -o PID,RSS,%CPU,NAME --sort=-rss 2>/dev/null | head -n 9
echo "===PROCS_END==="
"""


def _parse_int(val: str, default: int = 0) -> int:
    try:
        return int(float(val.strip()))
    except Exception:
        return default


def _parse_float(val: str, default: float = 0.0) -> float:
    try:
        return float(val.strip())
    except Exception:
        return default


def _extract_avg_ping(line: str) -> str:
    if not line:
        return "N/A"
    m = re.search(r"=\s*[0-9.]+/([0-9.]+)/", line)
    if m:
        return f"{float(m.group(1)):.1f} ms"
    if "100% packet loss" in line or "Network is unreachable" in line:
        return "Unreachable"
    return "N/A"


def _extract_cpu_usage(cpu_line: str) -> float:
    if not cpu_line:
        return 0.0
    m_idle = re.search(r"(\d+)%idle", cpu_line)
    m_cap = re.search(r"(\d+)%cpu", cpu_line)
    if m_idle and m_cap:
        cap = float(m_cap.group(1))
        idle = float(m_idle.group(1))
        if cap > 0:
            pct = ((cap - idle) / cap) * 100.0
            return round(max(0.0, min(100.0, pct)), 1)
    return 0.0


def _decode_battery_health(code: str) -> str:
    mapping = {
        "1": "Unknown",
        "2": "Good",
        "3": "Overheat",
        "4": "Dead",
        "5": "Over Voltage",
        "6": "Failure",
        "7": "Cold",
    }
    return mapping.get(code.strip(), "Good" if code else "Unknown")


def _detect_chipset(hardware: str, platform: str, chipname: str) -> str:
    combined = f"{hardware} {platform} {chipname}".lower()
    if any(k in combined for k in ("mt", "mediatek", "dimensity", "helio")):
        return "MediaTek"
    if any(k in combined for k in ("qcom", "qualcomm", "snapdragon", "sm", "sdm", "kona", "taro", "kalama", "pineapple")):
        return "Snapdragon"
    if any(k in combined for k in ("exynos", "s5e", "universal")):
        return "Exynos"
    if any(k in combined for k in ("kirin", "hi36", "hi62", "balong")):
        return "Kirin"
    return "Other"


def _parse_ui_version(oem: str, kv: Dict[str, str]) -> str:
    if oem == "Xiaomi":
        hyper = kv.get("HYPEROS", "")
        miui = kv.get("MIUI_VER", "")
        if hyper:
            return f"HyperOS {hyper} ({miui})" if miui else f"HyperOS {hyper}"
        return f"MIUI {miui}".strip() or "MIUI"
    if oem == "Samsung":
        oneui = kv.get("ONEUI", "")
        if re.match(r"^\d{5,6}$", oneui):
            v = int(oneui)
            return f"One UI {v // 10000}.{(v % 10000) // 100}"
        return f"One UI {oneui}".strip() or "One UI"
    if oem == "Huawei":
        magic = kv.get("MAGIC", "")
        emui = kv.get("EMUI", "")
        if magic:
            return f"MagicOS {magic}"
        return emui or "EMUI"
    return f"Android {kv.get('ANDROID', '')}"


def run_security_scan(adb: AdbClient, serial: str, installed: Set[str], dns_mode: str, dns_spec: str) -> List[SecurityFinding]:
    """Deep security, adware, dangerous permissions, and system stability scan."""
    findings: List[SecurityFinding] = []

    # 1. Known adware / silent dropper / risky store packages
    for pkg, reason in KNOWN_ADWARE_PACKAGES.items():
        if pkg in installed:
            sev = "HIGH" if "modded" in reason.lower() or "dropper" in reason.lower() else "MEDIUM"
            findings.append(SecurityFinding(sev, "Adware / Risky Package", pkg, reason, actionable_pkg=pkg))

    # 2. Private DNS suspicious domain check
    if dns_mode == "hostname" and dns_spec and dns_spec not in SAFE_PRIVATE_DNS_HOSTS:
        findings.append(
            SecurityFinding(
                "MEDIUM",
                "Suspicious Private DNS",
                dns_spec,
                "Custom Private DNS is neither Cloudflare, AdGuard, Google, nor Quad9.",
            )
        )

    # 3. Inspect accessibility services, device admins, non-Play sideloads with risky perms, /data/local/tmp & panics
    sec_script = r"""
echo "ACC=$(settings get secure enabled_accessibility_services)"
echo "NLS=$(settings get secure enabled_notification_listeners)"
echo "ADB_INSTALL_VER=$(settings get global verifier_verify_adb_installs)"
echo "DEV_ADMIN=$(dumpsys device_policy | grep -E 'ComponentInfo' | head -n 10 | tr '\n' '|')"
echo "TMP_EXEC=$(find /data/local/tmp -maxdepth 2 -type f \( -name '*.apk' -o -name '*.sh' -o -perm -111 \) 2>/dev/null | head -n 10 | tr '\n' '|')"
echo "PANICS=$(dumpsys dropbox 2>/dev/null | grep -E 'SYSTEM_LAST_KMSG|SYSTEM_TOMBSTONE|system_server_watchdog|KERNEL_PANIC' | tail -n 10 | wc -l)"
echo "===THIRDPARTY==="
for p in $(pm list packages -3 --user 0 | sed 's/package://'); do
  inst=$(dumpsys package "$p" 2>/dev/null | grep -m1 'installerPackageName=' | cut -d= -f2)
  sms=$(dumpsys package "$p" 2>/dev/null | grep -E 'android\.permission\.(READ_SMS|RECEIVE_SMS|REQUEST_INSTALL_PACKAGES): granted=true' | wc -l)
  if [ "$sms" -gt 0 ] || ( [ "$inst" != "com.android.vending" ] && [ "$inst" != "com.xiaomi.market" ] && [ "$inst" != "com.sec.android.app.samsungapps" ] && [ "$inst" != "com.huawei.appmarket" ] && [ -n "$inst" ] && [ "$inst" != "null" ] ); then
    echo "TP:$p|$inst|$sms"
  fi
done
"""
    out = adb.shell_script(serial, sec_script, timeout=60)
    kv: Dict[str, str] = {}
    tp_lines: List[str] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("TP:"):
            tp_lines.append(line[3:])
        elif "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v

    acc = kv.get("ACC", "")
    if acc and acc != "null":
        for svc in acc.split(":"):
            pkg = svc.split("/")[0]
            if pkg and not pkg.startswith(("com.google.android.marvin", "com.android.", "com.miui.", "com.samsung.", "com.huawei.")):
                findings.append(
                    SecurityFinding(
                        "MEDIUM",
                        "Accessibility Service",
                        pkg,
                        f"Third-party app holds full Accessibility UI control ({svc}).",
                    )
                )

    tmp_exec = [x for x in kv.get("TMP_EXEC", "").split("|") if x]
    for path in tmp_exec:
        findings.append(
            SecurityFinding(
                "MEDIUM",
                "/data/local/tmp Artifact",
                path,
                "Executable or APK binary found inside /data/local/tmp.",
            )
        )

    panics = _parse_int(kv.get("PANICS", "0"), 0)
    if panics > 0:
        findings.append(
            SecurityFinding(
                "INFO",
                "Kernel / Watchdog History",
                f"{panics} crash log(s)",
                "Recent kernel/watchdog crash logs exist in dropbox (can indicate unstable RAM/memory extension or buggy service).",
            )
        )

    for tp in tp_lines:
        parts = tp.split("|")
        if len(parts) == 3:
            pkg, installer, sms_cnt = parts[0], parts[1], _parse_int(parts[2], 0)
            if sms_cnt > 0:
                findings.append(
                    SecurityFinding(
                        "INFO",
                        "Elevated Permission (3rd-Party)",
                        pkg,
                        f"Granted {sms_cnt} sensitive permission(s) (SMS / Install Packages); installer={installer or 'unknown'}.",
                    )
                )
            elif installer not in ("com.android.vending", "com.xiaomi.market", "com.sec.android.app.samsungapps", "com.huawei.appmarket", ""):
                findings.append(
                    SecurityFinding(
                        "MEDIUM",
                        "Sideloaded / Alt-Store APK",
                        pkg,
                        f"Installed outside official stores via installer={installer}.",
                        actionable_pkg=pkg,
                    )
                )

    if not findings:
        findings.append(
            SecurityFinding(
                "INFO",
                "System Clean",
                "Zero Active Threats",
                "No known adware droppers, suspicious sideloads, or rogue accessibility listeners detected.",
            )
        )

    return findings


def build_hidden_gems(
    oem_family: str,
    kv: Dict[str, str],
    is_mediatek_mali: bool,
    max_fps: int,
) -> List[HiddenGem]:
    """Build catalog of discovered Hidden OS/ROM/CPU/GPU/ART Gems with live before/after state."""
    gems: List[HiddenGem] = []

    def _add(
        name: str,
        cat: str,
        key: str,
        cur: str,
        rec: str,
        desc: str,
        cmd: str,
    ) -> None:
        c = cur if cur and cur != "null" else "unset"
        gems.append(
            HiddenGem(
                name=name,
                category=cat,
                key=key,
                current_value=c,
                recommended_value=rec,
                description=desc,
                apply_cmd=cmd,
                already_optimal=(c.lower() == rec.lower()),
            )
        )

    _add(
        "Disable Native Boot Profiler (profcollect)",
        "Telemetry-Off",
        "device_config:profcollect_native_boot/enabled",
        kv.get("GEM_PROF", ""),
        "false",
        "Stops Android background binary CPU sampling profiler from wasting cycles.",
        "device_config put profcollect_native_boot enabled false",
    )
    _add(
        "Disable Frame Latency Tracker",
        "Telemetry-Off",
        "device_config:latency_tracker/enabled",
        kv.get("GEM_LAT", ""),
        "false",
        "Removes background latency tracing hooks on input & binder calls.",
        "device_config put latency_tracker enabled false",
    )
    _add(
        "Disable Interaction Jank Monitor",
        "Telemetry-Off",
        "device_config:interaction_jank_monitor/enabled",
        kv.get("GEM_JANK", ""),
        "false",
        "Eliminates system-wide frame-jank trace capture overhead.",
        "device_config put interaction_jank_monitor enabled false",
    )
    _add(
        "Disable ART Lock Contention Profiling",
        "ART/CPU",
        "device_config:runtime_native_boot/disable_lock_profiling",
        kv.get("GEM_LOCKPROF", ""),
        "true",
        "Removes runtime mutex contention instrumentation inside Android ART.",
        "device_config put runtime_native_boot disable_lock_profiling true",
    )
    _add(
        "Enable USAP App Pre-Fork Pool",
        "ART/CPU",
        "device_config:runtime_native_boot/usap_pool_enabled",
        kv.get("GEM_USAP", ""),
        "true",
        "Keeps pre-forked Zygote processes ready for near-instant app cold starts.",
        "device_config put runtime_native_boot usap_pool_enabled true",
    )
    _add(
        "Enable App RAM Compaction",
        "ART/CPU",
        "device_config:activity_manager/use_compaction",
        kv.get("GEM_COMPACT", ""),
        "true",
        "Compacts cached app heaps in RAM instead of thrashing ZRAM swap.",
        "device_config put activity_manager use_compaction true",
    )
    _add(
        "Enable ART Userfaultfd Concurrent GC",
        "ART/CPU",
        "device_config:runtime_native_boot/enable_uffd_gc_2",
        kv.get("UFFD", ""),
        "true",
        "Reduces GC stop-the-world micro-stutters (activates cleanly after reboot).",
        "device_config put runtime_native_boot enable_uffd_gc_2 true",
    )
    _add(
        "Enable IORap Predictive App Readahead",
        "ART/CPU",
        "device_config:runtime_native_boot/iorap_readahead_enable",
        kv.get("IORAP", ""),
        "true",
        "Prefetches flash blocks before app launch (activates after reboot).",
        "device_config put runtime_native_boot iorap_readahead_enable true",
    )
    _add(
        "Dirty-Region GPU Reuse",
        "GPU/Display",
        "prop:debug.hwui.render_dirty_regions",
        kv.get("GEM_DIRTY", ""),
        "true",
        "Skips redrawing unchanged UI regions so scrolling renders faster.",
        "setprop debug.hwui.render_dirty_regions true",
    )
    _add(
        "Disable Real-Time Window Blur Overhead",
        "GPU/Display",
        "global:disable_window_blurs",
        kv.get("BLUR_OFF", ""),
        "1",
        "Eliminates multi-pass Gaussian blur GPU work on notification shade & recents.",
        "settings put global disable_window_blurs 1",
    )

    if is_mediatek_mali:
        _add(
            "MediaTek Mali Video Integrity Guard (SkiaGL)",
            "GPU/Display",
            "prop:debug.hwui.renderer",
            kv.get("HWUI_RENDERER", ""),
            "skiagl",
            "Prevents SkiaVK diagonal green stride tearing in TikTok, Instagram & Snapchat.",
            "setprop debug.hwui.renderer skiagl && setprop debug.sf.latch_unsignaled 0 && setprop debug.sf.auto_latch_unsignaled 0",
        )

    if oem_family == "Xiaomi":
        _add(
            "HyperOS Launcher Fast Animation Rate",
            "Scheduler",
            "system:miui_home_animation_rate",
            kv.get("GEM_HOME_RATE", ""),
            "2",
            "Unlocks HyperOS's hidden fast launcher gesture & icon zoom speed (rate=2).",
            "settings put system miui_home_animation_rate 2",
        )
        _add(
            "HyperOS TurboSched V1 + V2 + Touch + VIP Task",
            "Scheduler",
            "system:cloud_turbo_sched_enable_v2",
            kv.get("GEM_TURBO2", ""),
            "true",
            "Wakes big/prime cores on touch & boosts foreground latency via VIP scheduler.",
            (
                "settings put system cloud_turbo_sched_enable true && "
                "settings put system cloud_turbo_sched_enable_v2 true && "
                "settings put system cloud_turbo_sched_enable_speed_touch true && "
                "settings put system cloud_turbo_sched_enable_core_app_optimizer true && "
                "settings put system cloud_turbo_sched_enable_viptask_balance true && "
                "settings put system cloud_turbo_sched_thermal_break_enable true"
            ),
        )
        _add(
            "Prevent HyperOS Downgrading Compiled Apps",
            "ART/CPU",
            "system:cloud_dexopt_downgrade_after_inactive_days",
            kv.get("GEM_DEXOPT_DAYS", ""),
            "365",
            "Keeps ARM64 (-m speed) native compilations intact for 365 days instead of downgrading.",
            "settings put system cloud_dexopt_downgrade_after_inactive_days 365",
        )
        _add(
            f"Unlock Hardware {max_fps} Hz (Smart-FPS / Thermal Limit Off)",
            "GPU/Display",
            "system:peak_refresh_rate",
            kv.get("CUR_FPS", ""),
            str(max_fps),
            "Removes HyperOS 60 Hz caps and thermal frame throttling.",
            f"settings put system peak_refresh_rate {max_fps} && settings put system user_refresh_rate {max_fps} && settings put system is_smart_fps 0 && settings put system thermal_limit_refresh_rate 0",
        )
    elif oem_family == "Samsung":
        _add(
            "Samsung Enhanced CPU Responsiveness",
            "Scheduler",
            "global:sem_enhanced_cpu_responsiveness",
            kv.get("GEM_ENH_CPU", ""),
            "1",
            "Hidden Samsung One UI flag that boosts foreground touch & scheduler response.",
            "settings put global sem_enhanced_cpu_responsiveness 1 && settings put global restricted_device_performance 0,0",
        )
    elif oem_family == "Huawei":
        _add(
            f"Unlock Huawei {max_fps} Hz Display Mode",
            "GPU/Display",
            "system:peak_refresh_rate",
            kv.get("CUR_FPS", ""),
            str(max_fps),
            "Sets display peak rate to hardware maximum.",
            f"settings put system peak_refresh_rate {max_fps} && settings put system hw_screen_refresh_rate {max_fps} 2>/dev/null",
        )

    return gems


def scan_device(
    adb: AdbClient,
    serial: str,
    keep_safe_packages: Optional[Set[str]] = None,
    include_security_scan: bool = True,
) -> DeviceSnapshot:
    """Perform a complete hardware, OS, performance, network, bloat, and security scan."""
    keep_set = keep_safe_packages or set()
    raw = adb.shell_script(serial, _PROBE_SCRIPT, timeout=45)

    kv: Dict[str, str] = {}
    wifi_lines: List[str] = []
    procs: List[str] = []
    in_wifi = False
    in_procs = False

    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if line == "===WIFI_START===":
            in_wifi = True
            continue
        if line == "===WIFI_END===":
            in_wifi = False
            continue
        if line == "===PROCS_START===":
            in_procs = True
            continue
        if line == "===PROCS_END===":
            in_procs = False
            continue

        if in_wifi:
            wifi_lines.append(line)
        elif in_procs:
            if line and not line.startswith("PID"):
                procs.append(line)
        elif "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v.strip()

    mfr = kv.get("MFR", "Android")
    brand = kv.get("BRAND", "")
    ui_hint = f"{kv.get('HYPEROS', '')} {kv.get('MIUI_VER', '')} {kv.get('ONEUI', '')} {kv.get('EMUI', '')} {kv.get('MAGIC', '')}"
    oem_family = detect_oem_family(mfr, brand, ui_hint)

    chipset = _detect_chipset(kv.get("HARDWARE", ""), kv.get("PLATFORM", ""), kv.get("CHIPNAME", ""))
    vulkan_driver = kv.get("VULKAN", "")
    sdk = _parse_int(kv.get("SDK", "34"), 34)
    supports_vulkan = bool(re.search(r"mali|adreno|xclipse|vulkan", vulkan_driver, re.I) or sdk >= 33)
    is_mediatek_mali = (chipset == "MediaTek") and ("mali" in vulkan_driver.lower() or vulkan_driver == "")

    mem_total_kb = _parse_float(kv.get("MEM_TOTAL_KB", "0"))
    mem_avail_kb = _parse_float(kv.get("MEM_AVAIL_KB", "0"))
    mem_free_kb = _parse_float(kv.get("MEM_FREE_KB", "0"))
    swap_total_kb = _parse_float(kv.get("SWAP_TOTAL_KB", "0"))
    swap_free_kb = _parse_float(kv.get("SWAP_FREE_KB", "0"))

    storage_parts = (kv.get("STORAGE", "0|0|0|0%") or "0|0|0|0%").split("|")
    while len(storage_parts) < 4:
        storage_parts.append("N/A")

    bat_design = _parse_int(kv.get("BAT_DESIGN", "0"), 0)
    if bat_design > 100000:  # microampere-hours -> mAh approx
        bat_level = max(1, _parse_int(kv.get("BAT_LEVEL", "100"), 100))
        bat_design = round((bat_design / 1000.0) / (bat_level / 100.0))
    bat_learned = _parse_int(kv.get("BAT_LEARNED", "0"), 0) or _parse_int(kv.get("BAT_EST", "0"), 0)
    bat_health_pct = round((bat_learned / 5000.0) * 100.0, 1) if bat_learned > 0 else 0.0

    cpu_temp_raw = _parse_float(kv.get("CPU_TEMP", "0"))
    cpu_temp_c = round(cpu_temp_raw / 1000.0, 1) if cpu_temp_raw > 1000 else round(cpu_temp_raw, 1)

    ext_ram_flag = kv.get("EXT_RAM_SIZE", "") if oem_family == "Samsung" else kv.get("EXT_RAM_MIUI", "")
    if not ext_ram_flag or ext_ram_flag == "null":
        ext_ram_flag = kv.get("EXT_RAM_MIUI", "") or kv.get("EXT_RAM_SIZE", "N/A")

    wifi_text = "\n".join(wifi_lines)
    wifi_connected = "Wifi is connected" in wifi_text
    rssi = re.search(r"RSSI:\s*([^\s,]+)", wifi_text)
    spd = re.search(r"Link speed:\s*([^\n]+)", wifi_text)
    freq = re.search(r"Frequency:\s*([^\n]+)", wifi_text)

    # Installed packages & compilation check
    pkg_out = adb.shell(serial, "pm list packages -e --user 0", timeout=20)
    installed: Set[str] = set()
    for line in pkg_out.splitlines():
        if line.startswith("package:"):
            installed.add(line[8:].strip())

    core_bloat = [p for p in get_bloat_catalog(oem_family, chipset, keep_set) if p in installed]
    optional_bloat = [p for p in get_optional_catalog(oem_family, keep_set) if p in installed]

    # Check compilation state on key apps
    key_apps = [p for p in KEY_COMPILE_CANDIDATES if p in installed]
    uncompiled: Dict[str, str] = {}
    if key_apps:
        chk_cmd = " ".join(f'echo "COMP:$p:$(dumpsys package {p} 2>/dev/null | grep -m1 status=)"' for p in key_apps[:15])
        comp_out = adb.shell_script(serial, f'for p in {" ".join(key_apps)}; do st=$(dumpsys package "$p" 2>/dev/null | grep -m1 "status="); echo "COMP:$p:$st"; done', timeout=45)
        for line in comp_out.splitlines():
            if line.startswith("COMP:"):
                _, p, st = (line.split(":", 2) + ["", ""])[:3]
                m_st = re.search(r"status=([a-zA-Z0-9_-]+)", st)
                cur_st = m_st.group(1) if m_st else "unknown"
                if cur_st != "speed":
                    uncompiled[p] = cur_st

    hogs_keep = [p for p in BACKGROUND_HOG_KEEP_NOTIFS if p in installed and p not in keep_set]
    hogs_strict = [p for p in BACKGROUND_HOG_STRICT if p in installed and p not in keep_set]

    rom_region = kv.get("CSC", "") or kv.get("REGION", "") or "Global"

    dns_mode = kv.get("DNS_MODE", "off")
    dns_spec = kv.get("DNS_HOST", "")
    sec_findings = run_security_scan(adb, serial, installed, dns_mode, dns_spec) if include_security_scan else []

    max_fps = max(60, _parse_int(kv.get("MAX_FPS", "60"), 60))
    cur_fps = _parse_int(kv.get("CUR_FPS", "60"), 60)
    hidden_gems = build_hidden_gems(oem_family, kv, is_mediatek_mali, max_fps)

    advisories: List[str] = []
    if swap_total_kb > 512 * 1024 and (ext_ram_flag not in ("0", "false")):
        advisories.append("Memory Extension / RAM Plus swap is active -> turning it OFF in Settings + Rebooting eliminates flash wear and lag.")
    if is_mediatek_mali and kv.get("HWUI_RENDERER", "") == "skiavk":
        advisories.append("MediaTek Mali GPU currently set to SkiaVK -> switch to SkiaGL + latch_unsignaled=0 to prevent Instagram/TikTok video distortion.")
    if cur_fps < max_fps:
        advisories.append(f"Display running at {cur_fps} Hz below hardware capability ({max_fps} Hz).")
    if kv.get("FREEZER", "") != "enabled":
        advisories.append("Android Cached Apps Freezer is disabled (wasting CPU/RAM on idle apps).")
    if uncompiled:
        advisories.append(f"{len(uncompiled)} key apps are not compiled to native ARM64 (-m speed).")

    return DeviceSnapshot(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        serial=serial,
        oem_family=oem_family,
        manufacturer=mfr,
        brand=brand,
        market_name=kv.get("MARKET") or kv.get("MODEL") or serial,
        model=kv.get("MODEL", "Unknown"),
        codename=kv.get("DEVICE", "Unknown"),
        rom_region=rom_region,
        android_version=kv.get("ANDROID", "?"),
        sdk_version=sdk,
        ui_version=_parse_ui_version(oem_family, kv),
        chipset_family=chipset,
        hardware_raw=f"{kv.get('HARDWARE', '')} / {kv.get('PLATFORM', '')}".strip(" /"),
        vulkan_driver=vulkan_driver or "none",
        supports_vulkan=supports_vulkan,
        is_mediatek_mali=is_mediatek_mali,
        bootloader_locked=(kv.get("LOCKED", "1") == "1"),
        ram_total_gb=round(mem_total_kb / (1024 * 1024), 2),
        ram_avail_gb=round(mem_avail_kb / (1024 * 1024), 2),
        ram_free_mb=round(mem_free_kb / 1024),
        swap_total_gb=round(swap_total_kb / (1024 * 1024), 2),
        swap_used_gb=round((swap_total_kb - swap_free_kb) / (1024 * 1024), 2),
        ext_ram_flag=ext_ram_flag,
        storage_size=storage_parts[0],
        storage_used=storage_parts[1],
        storage_avail=storage_parts[2],
        storage_pct=storage_parts[3],
        battery_level=_parse_int(kv.get("BAT_LEVEL", "0"), 0),
        battery_health_label=_decode_battery_health(kv.get("BAT_HEALTH", "2")),
        battery_temp_c=round(_parse_int(kv.get("BAT_TEMP", "0"), 0) / 10.0, 1),
        battery_voltage_mv=_parse_int(kv.get("BAT_VOLT", "0"), 0),
        battery_design_mah=bat_design,
        battery_learned_mah=bat_learned,
        battery_health_pct=bat_health_pct,
        battery_cycles=kv.get("BAT_CYCLES", "N/A"),
        cpu_load_avg=kv.get("LOAD", "N/A"),
        cpu_usage_pct=_extract_cpu_usage(kv.get("CPU_IDLE", "")),
        cpu_temp_c=cpu_temp_c,
        max_refresh_rate=max_fps,
        cur_refresh_rate=cur_fps,
        hwui_renderer=kv.get("HWUI_RENDERER", "") or "default",
        latch_unsignaled=kv.get("LATCH_UNSIG", "") or "default",
        cached_apps_freezer=kv.get("FREEZER", "") or "default",
        uffd_gc=kv.get("UFFD", "") or "default",
        iorap=kv.get("IORAP", "") or "default",
        animations_scale=kv.get("ANIM_WIN", "") or "1.0",
        window_blurs_disabled=kv.get("BLUR_OFF", "") or "0",
        private_dns_mode=dns_mode,
        private_dns_specifier=dns_spec,
        wifi_connected=wifi_connected,
        wifi_rssi=rssi.group(1) if rssi else "N/A",
        wifi_link_speed=spd.group(1).strip() if spd else "N/A",
        wifi_freq=freq.group(1).strip() if freq else "N/A",
        wifi_power_save=kv.get("WIFI_PS", "default"),
        gateway_ping_ms=_extract_avg_ping(kv.get("PING_GW", "")),
        dns_1111_ping_ms=_extract_avg_ping(kv.get("PING_1111", "")),
        private_dns_ping_ms=_extract_avg_ping(kv.get("PING_DNS", "")),
        installed_packages=installed,
        core_bloat=core_bloat,
        optional_bloat=optional_bloat,
        uncompiled_key_apps=uncompiled,
        background_hogs_keep_notif=hogs_keep,
        background_hogs_strict=hogs_strict,
        top_processes=procs,
        security_findings=sec_findings,
        hidden_gems=hidden_gems,
        advisories=advisories,
    )
