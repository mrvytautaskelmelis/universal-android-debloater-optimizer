"""Non-root ADB Optimization, Debloat, Restore, ARM64 Compile, and Network Engine."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Set

from .adb_client import AdbClient
from .catalogs import ESSENTIAL_SAFETY_BLACKLIST, KEY_COMPILE_CANDIDATES
from .scanner import DeviceSnapshot, HiddenGem, scan_device


LogCallback = Callable[[str], None]


@dataclass
class OptimizationConfig:
    keep_safe_packages: Set[str] = field(default_factory=set)
    debloat_core: bool = True
    optional_packages_to_remove: List[str] = field(default_factory=list)
    apply_speed_boost: bool = True
    lock_max_hz: bool = False
    allow_experimental_vulkan: bool = False
    apply_network_boost: bool = True
    dns_provider: str = "dns.adguard-dns.com"  # one.one.one.one | dns.adguard-dns.com | auto
    clamp_background_hogs: bool = True
    compile_arm64_and_trim: bool = True
    run_bg_dexopt: bool = False


@dataclass
class OptimizationResult:
    uninstalled_packages: List[str] = field(default_factory=list)
    disabled_packages: List[str] = field(default_factory=list)
    skipped_packages: List[str] = field(default_factory=list)
    compiled_packages: List[str] = field(default_factory=list)
    clamped_keep_notif: List[str] = field(default_factory=list)
    clamped_strict: List[str] = field(default_factory=list)
    instructions: List[str] = field(default_factory=list)
    needs_reboot: bool = False
    needs_memory_ext_off: bool = False


def debloat_packages(
    adb: AdbClient,
    serial: str,
    packages: List[str],
    keep_safe_packages: Set[str],
    log: LogCallback,
) -> tuple[List[str], List[str], List[str]]:
    """Uninstall or disable non-essential packages for user 0 safely."""
    blocked = ESSENTIAL_SAFETY_BLACKLIST | keep_safe_packages
    targets = [p for p in packages if p and p not in blocked]
    if not targets:
        log("No removable bloat packages selected (protected essential & keep-safe apps skipped).")
        return [], [], []

    pkg_lines = "\n".join(targets)
    script = f"""
for p in $(cat <<'EOF'
{pkg_lines}
EOF
); do
  am force-stop "$p" 2>/dev/null
  out=$(pm uninstall --user 0 "$p" 2>&1)
  if echo "$out" | grep -q "Success"; then
    echo "UNINSTALLED:$p"
  else
    out2=$(pm disable-user --user 0 "$p" 2>&1)
    pm clear "$p" >/dev/null 2>&1
    if echo "$out2" | grep -qiE "disabled|new state"; then
      echo "DISABLED:$p"
    else
      echo "SKIP:$p -> $out"
    fi
  fi
done
"""
    raw = adb.shell_script(serial, script, timeout=180)
    uninstalled, disabled, skipped = [], [], []
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("UNINSTALLED:"):
            pkg = line[len("UNINSTALLED:") :]
            uninstalled.append(pkg)
            log(f"  [UNINSTALLED] {pkg}")
        elif line.startswith("DISABLED:"):
            pkg = line[len("DISABLED:") :]
            disabled.append(pkg)
            log(f"  [DISABLED]    {pkg}")
        elif line.startswith("SKIP:"):
            skipped.append(line[len("SKIP:") :])
            log(f"  [SKIP]        {line[len('SKIP:') :]}")
    return uninstalled, disabled, skipped


def restore_package(adb: AdbClient, serial: str, package: str, log: LogCallback) -> str:
    pkg = package.strip()
    if not pkg:
        return "Empty package name."
    out = adb.shell_script(
        serial,
        f'cmd package install-existing "{pkg}" 2>&1; pm enable --user 0 "{pkg}" 2>&1',
        timeout=30,
    )
    log(f"Restore {pkg}: {out.strip()}")
    return out.strip()


def apply_speed_optimization(
    adb: AdbClient,
    snap: DeviceSnapshot,
    lock_max_hz: bool,
    allow_experimental_vulkan: bool,
    log: LogCallback,
) -> None:
    """Apply OEM-tailored display, thermal, scheduler, ART GC/IORap, and GPU stability tweaks."""
    max_hz = snap.max_refresh_rate or 120
    # Safety: MediaTek Mali GPUs exhibit diagonal green stride corruption with SkiaVK + latch_unsignaled=1.
    if snap.is_mediatek_mali or not allow_experimental_vulkan or not snap.supports_vulkan:
        gpu_cmds = (
            "setprop debug.hwui.renderer skiagl\n"
            "setprop debug.hwui.render_dirty_regions true\n"
            "setprop debug.sf.latch_unsignaled 0\n"
            "setprop debug.sf.auto_latch_unsignaled 0\n"
            "setprop debug.sf.disable_backpressure 0\n"
            "setprop debug.sf.predict_hwc_composition_strategy 1\n"
            "setprop debug.sf.set_idle_timer_ms 2500\n"
            "setprop debug.hwui.use_buffer_age true\n"
            'echo "GPU=SkiaGL + Dirty-Region Reuse (MediaTek-Mali / stability-safe mode)"'
        )
    else:
        gpu_cmds = (
            "setprop debug.hwui.renderer skiavk\n"
            "setprop debug.hwui.render_dirty_regions true\n"
            "setprop debug.sf.latch_unsignaled 1\n"
            "setprop debug.hwui.use_buffer_age true\n"
            'echo "GPU=SkiaVK + Dirty-Region Reuse (Vulkan Hardware UI)"'
        )

    common_cmds = f"""
# Common Android Animation, Blur-Off, Profilers-Off, ART & Freezer Tuning
settings put global window_animation_scale 0.25
settings put global transition_animation_scale 0.25
settings put global animator_duration_scale 0.25
settings put global transition_animation_duration_ratio 0.5
settings put global disable_window_blurs 1
settings put global activity_starts_logging_enabled 0
settings put secure long_press_timeout 200
settings put secure multi_press_timeout 200
settings put global personalized_ad_enabled 0
settings put secure limit_ad_tracking 1
settings put global send_action_app_error 0
settings put global upload_apk_enable 0

device_config put profcollect_native_boot enabled false
device_config put latency_tracker enabled false
device_config put interaction_jank_monitor enabled false
device_config put runtime_native_boot disable_lock_profiling true
device_config put runtime_native_boot usap_pool_enabled true
device_config put activity_manager use_compaction true
device_config put activity_manager max_cached_processes 64
device_config put activity_manager bg_current_drain_auto_restrict_abusive_apps_enabled true
device_config put activity_manager_native_boot use_freezer true
device_config put runtime_native_boot enable_uffd_gc_2 true
device_config put runtime_native_boot iorap_readahead_enable true
settings put global cached_apps_freezer enabled
{gpu_cmds}
"""

    if snap.oem_family == "Xiaomi":
        min_hz_cmd = (
            f"settings put system min_refresh_rate {max_hz}\nsettings put secure min_refresh_rate {max_hz}"
            if lock_max_hz
            else "settings delete system min_refresh_rate 2>/dev/null\nsettings delete secure min_refresh_rate 2>/dev/null"
        )
        rt_apps = [
            p
            for p in (
                "com.miui.home",
                "com.mi.android.globallauncher",
                "com.android.systemui",
                "com.android.camera",
                "com.miui.gallery",
                "com.facebook.orca",
                "com.snapchat.android",
                "com.whatsapp",
                "org.telegram.messenger",
                "com.android.chrome",
            )
            if p in snap.installed_packages
        ]
        turbo_apps = [
            p
            for p in ("com.facebook.orca", "com.snapchat.android", "com.whatsapp", "org.telegram.messenger")
            if p in snap.installed_packages
        ]
        rt_cmd = f'settings put system rt_pkg_white_list "{",".join(rt_apps)}"' if rt_apps else "true"
        turbo_cmd = f'settings put system turbo_sched_core_app_list "{",".join(turbo_apps)}"' if turbo_apps else "true"
        oem_cmds = f"""
{min_hz_cmd}
settings put system peak_refresh_rate {max_hz}
settings put system user_refresh_rate {max_hz}
settings put system miui_refresh_rate {max_hz}
settings put secure user_refresh_rate {max_hz}
settings put secure miui_refresh_rate {max_hz}
settings put system thermal_limit_refresh_rate 0
settings put system is_smart_fps 0
settings put system miui_home_animation_rate 2
settings put system cloud_turbo_sched_enable true
settings put system cloud_turbo_sched_enable_v2 true
settings put system cloud_turbo_sched_enable_speed_touch true
settings put system cloud_turbo_sched_enable_core_app_optimizer true
settings put system cloud_turbo_sched_enable_viptask_balance true
settings put system cloud_turbo_sched_thermal_break_enable true
settings put system rt_enable_templimit true
settings put system rt_templimit_bottom 48
settings put system rt_templimit_ceiling 53
settings put system cloud_dexopt_downgrade_after_inactive_days 365
settings put system speed_mode 1
settings put secure speed_mode_enable 1
settings put global DYNAMIC_PERFORMANCE_DEFAULT_STATUS 1
settings put global enable_flick_optimization 1
settings put global isExternalRamOn 0
settings put system msa_switch 0
settings put secure upload_debug_log_pref 0
settings put secure upload_log_pref 0
settings put secure user_experience_program 0
settings put global com.miui.home.setting_recommend_app 0
{rt_cmd}
{turbo_cmd}
"""
    elif snap.oem_family == "Samsung":
        min_hz_cmd = f"settings put system min_refresh_rate {max_hz}.0" if lock_max_hz else "settings put system min_refresh_rate 24.0"
        oem_cmds = f"""
settings put secure refresh_rate_mode 1
settings put system peak_refresh_rate {max_hz}.0
{min_hz_cmd}
settings put global sem_enhanced_cpu_responsiveness 1
settings put global restricted_device_performance 0,0
settings put global ram_expand_size 0
settings put system transition_animation_duration_ratio 0.5
settings put secure disable_window_blurs 1
settings put global dbsc_consent_personal_ad_agree_value false
settings put global dbsc_consent_marketing_agree_value false
settings put system samsung_errorlog_agree 0
settings put system marketing_info_agree 0
"""
    elif snap.oem_family == "Huawei":
        min_hz_cmd = f"settings put system min_refresh_rate {max_hz}" if lock_max_hz else "settings delete system min_refresh_rate 2>/dev/null"
        oem_cmds = f"""
{min_hz_cmd}
settings put system peak_refresh_rate {max_hz}
settings put system hw_screen_refresh_rate {max_hz} 2>/dev/null
settings put secure smart_power_save 0 2>/dev/null
settings put secure user_experience_program 0 2>/dev/null
settings put global hw_ad_tracking_limit 1 2>/dev/null
"""
    else:
        min_hz_cmd = f"settings put system min_refresh_rate {max_hz}" if lock_max_hz else "true"
        oem_cmds = f"""
settings put system peak_refresh_rate {max_hz}
{min_hz_cmd}
"""

    log(f"Applying {snap.oem_family} speed, display ({max_hz} Hz), ART GC/IORap, and GPU stability tweaks...")
    out = adb.shell_script(snap.serial, common_cmds + oem_cmds + '\necho "DONE_SPEED_BOOST"', timeout=60)
    for line in out.splitlines():
        if line.strip():
            log(f"  {line.strip()}")


def apply_network_optimization(
    adb: AdbClient,
    snap: DeviceSnapshot,
    dns_provider: str,
    log: LogCallback,
) -> None:
    """Apply Wi-Fi low-latency tweaks, disable background Wi-Fi/BLE scanning drains, and set Private DNS."""
    dns_cmds = (
        "settings put global private_dns_mode opportunistic"
        if dns_provider == "auto"
        else f"settings put global private_dns_mode hostname\nsettings put global private_dns_specifier {dns_provider}"
    )

    oem_net = ""
    if snap.oem_family == "Xiaomi":
        prio = [
            p
            for p in (
                "com.facebook.orca",
                "com.snapchat.android",
                "com.whatsapp",
                "org.telegram.messenger",
                "com.instagram.android",
                "com.zhiliaoapp.musically",
                "com.google.android.youtube",
                "com.android.chrome",
            )
            if p in snap.installed_packages
        ]
        csv = ",".join(prio)
        oem_net = (
            "settings put system link_turbo_mode 0\n"
            "settings put system linkturbo_is_enable 0\n"
            "settings put global fast_connect_ble_scan_mode 0\n"
            "settings put global bluetooth_support_xiao_ai_scan 0\n"
        )
        if csv:
            oem_net += (
                f'settings put global fiveg_speed_white_list_pkg_name "{csv}"\n'
                f'settings put global mobile_tc_white_list_pkg_name "{csv},com.google.android.gms,com.xiaomi.xmsf"\n'
            )
    elif snap.oem_family == "Samsung":
        oem_net = (
            "settings put global sem_wifi_switch_to_better_wifi_enabled 0\n"
            "settings put global wifi_watchdog_poor_network_test_enabled 0\n"
            "settings put global sem_wifi_network_rating_scorer_enabled_labs 0\n"
        )
    elif snap.oem_family == "Huawei":
        oem_net = (
            "settings put system wifi_cloud_security_check 0 2>/dev/null\n"
            "settings put system smart_network_switching 0 2>/dev/null\n"
        )

    comms = [
        p
        for p in (
            "com.facebook.orca",
            "com.snapchat.android",
            "com.whatsapp",
            "org.telegram.messenger",
            "com.discord",
            "com.google.android.apps.walletnfcrel",
        )
        if p in snap.installed_packages
    ]
    comms_lines = "\n".join(comms)

    script = f"""
cmd wifi set-scan-always-available disabled 2>/dev/null
cmd wifi set-verbose-logging disabled 2>/dev/null
settings put global wifi_scan_always_enabled 0
settings put global ble_scan_always_enabled 0
settings put global wifi_scan_throttle_enabled 1
settings put global wifi_networks_available_notification_on 0
settings put global wifi_power_save 0
settings put global wifi_suspend_optimizations_enabled 0
settings put global wifi_sleep_policy 2
settings put global adaptive_connectivity_enabled 0
settings put global network_scoring_ui_enabled 0
settings put global tcp_default_init_rwnd 60
settings put global mobile_data_always_on 1
{dns_cmds}
{oem_net}
for p in $(cat <<'EOF'
{comms_lines}
EOF
); do
  [ -z "$p" ] && continue
  uid=$(dumpsys package "$p" 2>/dev/null | grep -m1 -oE "appId=[0-9]+|userId=[0-9]+" | head -n1 | cut -d= -f2)
  if [ -n "$uid" ]; then
    cmd netpolicy add restrict-background-whitelist "$uid" 2>/dev/null
    echo "NETPOLICY_WHITELIST:$p (uid=$uid)"
  fi
done
echo "DONE_NETWORK_BOOST"
"""
    log(f"Applying Wi-Fi low-latency, 5G stability, and Private DNS ({dns_provider})...")
    out = adb.shell_script(snap.serial, script, timeout=60)
    for line in out.splitlines():
        if line.strip():
            log(f"  {line.strip()}")


def apply_background_clamping(
    adb: AdbClient,
    serial: str,
    keep_notif_pkgs: List[str],
    strict_pkgs: List[str],
    log: LogCallback,
) -> tuple[List[str], List[str]]:
    """Restrict background CPU hogs while preserving notifications for social apps."""
    keep_lines = "\n".join(keep_notif_pkgs)
    strict_lines = "\n".join(strict_pkgs)
    script = f"""
for p in $(cat <<'EOF'
{keep_lines}
EOF
); do
  [ -z "$p" ] && continue
  cmd appops set "$p" RUN_ANY_IN_BACKGROUND ignore
  cmd appops set "$p" RUN_IN_BACKGROUND ignore
  cmd appops set "$p" WAKE_LOCK allow
  cmd appops set "$p" POST_NOTIFICATION allow
  am set-standby-bucket "$p" working_set
  echo "CLAMP_KEEP_NOTIF:$p"
done
for p in $(cat <<'EOF'
{strict_lines}
EOF
); do
  [ -z "$p" ] && continue
  cmd appops set "$p" RUN_ANY_IN_BACKGROUND ignore
  cmd appops set "$p" RUN_IN_BACKGROUND ignore
  cmd appops set "$p" WAKE_LOCK ignore
  cmd appops set "$p" POST_NOTIFICATION ignore
  am set-standby-bucket "$p" restricted
  am force-stop "$p"
  echo "CLAMP_STRICT:$p"
done
"""
    out = adb.shell_script(serial, script, timeout=60)
    res_keep, res_strict = [], []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("CLAMP_KEEP_NOTIF:"):
            p = line[len("CLAMP_KEEP_NOTIF:") :]
            res_keep.append(p)
            log(f"  [BG CLAMP | Notifs ON] {p}")
        elif line.startswith("CLAMP_STRICT:"):
            p = line[len("CLAMP_STRICT:") :]
            res_strict.append(p)
            log(f"  [BG CLAMP | Strict]    {p}")
    return res_keep, res_strict


def compile_arm64_and_trim(
    adb: AdbClient,
    snap: DeviceSnapshot,
    run_bg_dexopt: bool,
    log: LogCallback,
) -> List[str]:
    """Run pm trim-caches, sm fstrim, full ARM64 -m speed compilation, and optional bg-dexopt-job."""
    targets = [p for p in KEY_COMPILE_CANDIDATES if p in snap.installed_packages]
    log("Trimming app caches and running UFS flash storage TRIM (sm fstrim)...")
    trim_out = adb.shell_script(serial=snap.serial, script="pm trim-caches 999999999999 2>&1; sm fstrim 2>&1", timeout=60)
    for line in trim_out.splitlines():
        if line.strip():
            log(f"  {line.strip()}")

    compiled: List[str] = []
    log(f"Compiling {len(targets)} core apps into native ARM64 (-m speed)...")
    for pkg in targets:
        try:
            res = adb.shell(snap.serial, f'cmd package compile -m speed -f "{pkg}" 2>&1', timeout=240).strip()
        except subprocess.TimeoutExpired:
            log(f"  COMPILE {pkg} -> SKIPPED (timed out after 240s; continuing)")
            continue
        if "Success" in res:
            compiled.append(pkg)
        log(f"  COMPILE {pkg} -> {res or 'done'}")

    if run_bg_dexopt:
        log("Running system-wide cmd package bg-dexopt-job (may take 30-90s)...")
        try:
            dex_out = adb.shell(snap.serial, "cmd package bg-dexopt-job 2>&1", timeout=180).strip()
        except subprocess.TimeoutExpired:
            dex_out = "still running on the device (timed out after 180s; continuing)"
        log(f"  bg-dexopt-job -> {dex_out or 'done'}")

    return compiled


def apply_selected_hidden_gems(
    adb: AdbClient,
    serial: str,
    gems: List[HiddenGem],
    log: LogCallback,
) -> int:
    """Apply user-selected Hidden Gems cleanly."""
    applied = 0
    for gem in gems:
        out = adb.shell(serial, gem.apply_cmd, timeout=30).strip()
        log(f"  [GEM APPLIED] {gem.name} -> {gem.recommended_value} {out}")
        applied += 1
    return applied


def apply_post_reboot_boost(
    adb: AdbClient,
    snap: DeviceSnapshot,
    allow_experimental_vulkan: bool,
    log: LogCallback,
) -> None:
    """Re-apply non-persistent runtime props after a phone reboot."""
    use_vk = (not snap.is_mediatek_mali) and allow_experimental_vulkan and snap.supports_vulkan
    renderer = "skiavk" if use_vk else "skiagl"
    latch = "1" if use_vk else "0"
    extra = ""
    if snap.oem_family == "Xiaomi":
        extra = (
            "settings put system speed_mode 1 && settings put secure speed_mode_enable 1 && "
            f"settings put system miui_home_animation_rate 2 && settings put system min_refresh_rate {snap.max_refresh_rate} && "
            f"settings put system peak_refresh_rate {snap.max_refresh_rate}"
        )
    elif snap.oem_family == "Samsung":
        extra = "settings put global sem_enhanced_cpu_responsiveness 1"

    cmd = (
        f"setprop debug.hwui.renderer {renderer} && "
        f"setprop debug.sf.latch_unsignaled {latch} && "
        "setprop debug.sf.auto_latch_unsignaled 0 && "
        "setprop debug.hwui.use_buffer_age true"
    )
    if extra:
        cmd += f" && {extra}"
    out = adb.shell(snap.serial, cmd, timeout=30)
    log(f"Applied post-reboot boost ({renderer}, latch={latch}): {out.strip() or 'OK'}")


def build_post_instructions(snap: DeviceSnapshot, result: OptimizationResult) -> List[str]:
    """Generate clear, phone-specific user instructions after optimization."""
    steps: List[str] = []
    if snap.swap_total_gb > 0.5 and snap.ext_ram_flag not in ("0", "false"):
        if snap.oem_family == "Xiaomi":
            steps.append(
                f"Turn OFF Memory Extension manually ({snap.swap_total_gb} GB swap is active): "
                "Settings -> Additional settings -> Memory extension -> Off."
            )
        elif snap.oem_family == "Samsung":
            steps.append(
                f"Turn OFF RAM Plus manually ({snap.swap_total_gb} GB swap is active): "
                "Settings -> Device care -> Memory -> RAM Plus -> Off."
            )
        else:
            steps.append("Check Settings -> Storage/Memory and turn OFF Virtual RAM / Memory Extension if available.")

    steps.append(
        "Reboot your phone now so ART UFFD Concurrent GC, IORap predictive readahead, "
        "and Memory Extension changes take full effect."
    )
    steps.append(
        "After rebooting, click 'Apply Post-Reboot Runtime Boost' inside this app "
        "(or run the exported .bat script) to lock runtime renderer & SurfaceFlinger tweaks."
    )
    if snap.is_mediatek_mali:
        steps.append(
            "MediaTek Mali GPU protection active: renderer locked to SkiaGL (latch_unsignaled=0) "
            "to prevent green/diagonal video tearing in TikTok, Instagram, and Snapchat."
        )
    return steps


def export_post_reboot_bat(output_dir: Path, snap: DeviceSnapshot, allow_experimental_vulkan: bool) -> Path:
    """Create a standalone clickable post-reboot script tailored to the connected device."""
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_model = "".join(c if c.isalnum() or c in "-_" else "_" for c in (snap.model or "android"))
    out_file = output_dir / f"post_reboot_boost_{safe_model}.bat"

    use_vk = (not snap.is_mediatek_mali) and allow_experimental_vulkan and snap.supports_vulkan
    renderer = "skiavk" if use_vk else "skiagl"
    latch = "1" if use_vk else "0"
    oem_extra = ""
    if snap.oem_family == "Xiaomi":
        oem_extra = f" && settings put system speed_mode 1 && settings put secure speed_mode_enable 1 && settings put system miui_home_animation_rate 2 && settings put system peak_refresh_rate {snap.max_refresh_rate}"
    elif snap.oem_family == "Samsung":
        oem_extra = " && settings put global sem_enhanced_cpu_responsiveness 1"

    content = f"""@echo off
setlocal enabledelayedexpansion
set "ADB=%LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe"
if not exist "%ADB%" set "ADB=adb.exe"

for /f "tokens=1,2" %%a in ('"%ADB%" devices') do (
    if "%%b"=="device" (
        echo %%a | findstr /b "emulator-" >nul
        if errorlevel 1 (
            set "SER=%%a"
            goto :found
        )
    )
)
echo [!] No authorized physical Android device found.
pause
exit /b 1

:found
echo Applying post-reboot runtime boost for {snap.market_name} ({snap.model}) on %SER%...
"%ADB%" -s %SER% shell "setprop debug.hwui.renderer {renderer} && setprop debug.sf.latch_unsignaled {latch} && setprop debug.sf.auto_latch_unsignaled 0 && setprop debug.hwui.use_buffer_age true{oem_extra}"
echo Done!
pause
"""
    out_file.write_text(content, encoding="utf-8")
    return out_file


def run_full_one_click_optimize(
    adb: AdbClient,
    before_snap: DeviceSnapshot,
    cfg: OptimizationConfig,
    log: LogCallback,
) -> tuple[OptimizationResult, DeviceSnapshot]:
    """Execute the complete safe One-Click Optimization pipeline and capture After telemetry."""
    res = OptimizationResult()

    if cfg.debloat_core:
        targets = list(before_snap.core_bloat) + [
            p for p in cfg.optional_packages_to_remove if p in before_snap.installed_packages
        ]
        log(f"--- Step 1/5: Safe Debloating ({len(targets)} packages) ---")
        u, d, s = debloat_packages(adb, before_snap.serial, targets, cfg.keep_safe_packages, log)
        res.uninstalled_packages.extend(u)
        res.disabled_packages.extend(d)
        res.skipped_packages.extend(s)

    if cfg.apply_speed_boost:
        log("--- Step 2/5: Speed, Display Hz, Thermal & ART Optimization ---")
        apply_speed_optimization(adb, before_snap, cfg.lock_max_hz, cfg.allow_experimental_vulkan, log)

    if cfg.apply_network_boost:
        log("--- Step 3/5: Wi-Fi, 5G QoS & Private DNS Optimization ---")
        apply_network_optimization(adb, before_snap, cfg.dns_provider, log)

    if cfg.clamp_background_hogs:
        log("--- Step 4/5: Clamping Background Drainers (Notifications Kept Safe) ---")
        rk, rs = apply_background_clamping(
            adb,
            before_snap.serial,
            before_snap.background_hogs_keep_notif,
            before_snap.background_hogs_strict,
            log,
        )
        res.clamped_keep_notif.extend(rk)
        res.clamped_strict.extend(rs)

    if cfg.compile_arm64_and_trim:
        log("--- Step 5/5: Cache Trim, UFS fstrim & ARM64 -m speed Compilation ---")
        res.compiled_packages = compile_arm64_and_trim(adb, before_snap, cfg.run_bg_dexopt, log)

    log("--- Refreshing Post-Optimization Verification Scan ---")
    after_snap = scan_device(adb, before_snap.serial, cfg.keep_safe_packages, include_security_scan=True)
    res.needs_reboot = True
    res.needs_memory_ext_off = (after_snap.swap_total_gb > 0.5 and after_snap.ext_ram_flag not in ("0", "false"))
    res.instructions = build_post_instructions(after_snap, res)
    return res, after_snap
