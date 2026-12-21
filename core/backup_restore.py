"""Backup and 1-Click Restore Point engine for phone settings, props, AppOps, and packages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
import json
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .adb_client import AdbClient


LogCallback = Callable[[str], None]

# Settings keys captured before any optimization runs
SETTINGS_KEYS_TO_BACKUP: Dict[str, List[str]] = {
    "global": [
        "window_animation_scale",
        "transition_animation_scale",
        "animator_duration_scale",
        "transition_animation_duration_ratio",
        "disable_window_blurs",
        "activity_starts_logging_enabled",
        "personalized_ad_enabled",
        "send_action_app_error",
        "upload_apk_enable",
        "cached_apps_freezer",
        "isExternalRamOn",
        "ram_expand_size",
        "DYNAMIC_PERFORMANCE_DEFAULT_STATUS",
        "enable_flick_optimization",
        "com.miui.home.setting_recommend_app",
        "pref_open_game_booster",
        "gamebooster_vision_enhance_default_switch",
        "sem_enhanced_cpu_responsiveness",
        "restricted_device_performance",
        "dbsc_consent_personal_ad_agree_value",
        "dbsc_consent_marketing_agree_value",
        "sem_wifi_switch_to_better_wifi_enabled",
        "wifi_watchdog_poor_network_test_enabled",
        "sem_wifi_network_rating_scorer_enabled_labs",
        "private_dns_mode",
        "private_dns_specifier",
        "wifi_scan_always_enabled",
        "ble_scan_always_enabled",
        "fast_connect_ble_scan_mode",
        "bluetooth_support_xiao_ai_scan",
        "wifi_scan_throttle_enabled",
        "auto_wifi",
        "wifi_networks_available_notification_on",
        "wifi_power_save",
        "wifi_suspend_optimizations_enabled",
        "wifi_sleep_policy",
        "adaptive_connectivity_enabled",
        "network_scoring_ui_enabled",
        "tcp_default_init_rwnd",
        "mobile_data_always_on",
        "fiveg_speed_white_list_pkg_name",
        "mobile_tc_white_list_pkg_name",
        "hw_ad_tracking_limit",
    ],
    "system": [
        "min_refresh_rate",
        "peak_refresh_rate",
        "user_refresh_rate",
        "miui_refresh_rate",
        "thermal_limit_refresh_rate",
        "is_smart_fps",
        "miui_home_animation_rate",
        "speed_mode",
        "POWER_PERFORMANCE_MODE_OPEN",
        "rt_pkg_white_list",
        "turbo_sched_core_app_list",
        "cloud_turbo_sched_enable",
        "cloud_turbo_sched_enable_v2",
        "cloud_turbo_sched_enable_speed_touch",
        "cloud_turbo_sched_enable_core_app_optimizer",
        "cloud_turbo_sched_enable_viptask_balance",
        "cloud_turbo_sched_thermal_break_enable",
        "rt_enable_templimit",
        "rt_templimit_bottom",
        "rt_templimit_ceiling",
        "cloud_dexopt_downgrade_after_inactive_days",
        "msa_switch",
        "link_turbo_mode",
        "linkturbo_is_enable",
        "transition_animation_duration_ratio",
        "samsung_errorlog_agree",
        "marketing_info_agree",
        "hw_screen_refresh_rate",
        "wifi_cloud_security_check",
        "smart_network_switching",
    ],
    "secure": [
        "min_refresh_rate",
        "user_refresh_rate",
        "miui_refresh_rate",
        "speed_mode_enable",
        "long_press_timeout",
        "multi_press_timeout",
        "limit_ad_tracking",
        "upload_debug_log_pref",
        "upload_log_pref",
        "user_experience_program",
        "refresh_rate_mode",
        "disable_window_blurs",
        "smart_power_save",
    ],
}

DEVICE_CONFIG_KEYS_TO_BACKUP: List[tuple[str, str]] = [
    ("activity_manager", "max_cached_processes"),
    ("activity_manager", "bg_current_drain_auto_restrict_abusive_apps_enabled"),
    ("activity_manager", "use_compaction"),
    ("activity_manager_native_boot", "use_freezer"),
    ("runtime_native_boot", "enable_uffd_gc_2"),
    ("runtime_native_boot", "iorap_readahead_enable"),
    ("runtime_native_boot", "disable_lock_profiling"),
    ("runtime_native_boot", "usap_pool_enabled"),
    ("profcollect_native_boot", "enabled"),
    ("latency_tracker", "enabled"),
    ("interaction_jank_monitor", "enabled"),
]

PROPS_TO_BACKUP: List[str] = [
    "debug.hwui.renderer",
    "debug.hwui.render_dirty_regions",
    "debug.hwui.use_buffer_age",
    "debug.sf.latch_unsignaled",
    "debug.sf.auto_latch_unsignaled",
    "debug.sf.disable_backpressure",
    "debug.sf.predict_hwc_composition_strategy",
    "debug.sf.set_idle_timer_ms",
]


@dataclass
class RestorePoint:
    backup_id: str
    created_at: str
    label: str
    serial: str
    market_name: str
    model: str
    oem_family: str
    settings: Dict[str, Dict[str, str]] = field(default_factory=dict)
    device_config: Dict[str, str] = field(default_factory=dict)
    props: Dict[str, str] = field(default_factory=dict)
    standby_buckets: Dict[str, str] = field(default_factory=dict)
    installed_bloat_snapshot: List[str] = field(default_factory=list)
    file_path: str = ""

    @property
    def display_title(self) -> str:
        return f"{self.created_at} | {self.market_name} ({self.model}) — {self.label}"


def capture_restore_point(
    adb: AdbClient,
    serial: str,
    backup_dir: Path,
    market_name: str,
    model: str,
    oem_family: str,
    label: str,
    candidate_bloat: List[str],
    candidate_hogs: List[str],
    log: Optional[LogCallback] = None,
) -> RestorePoint:
    """Capture a full settings, device_config, props, buckets, and package baseline to JSON."""
    backup_dir.mkdir(parents=True, exist_ok=True)

    lines: List[str] = []
    for ns, keys in SETTINGS_KEYS_TO_BACKUP.items():
        for k in keys:
            lines.append(f'v=$(settings get {ns} "{k}" 2>/dev/null); echo "SET|{ns}|{k}|$v"')
    for ns, k in DEVICE_CONFIG_KEYS_TO_BACKUP:
        lines.append(f'v=$(device_config get {ns} "{k}" 2>/dev/null); echo "DC|{ns}/{k}|$v"')
    for p in PROPS_TO_BACKUP:
        lines.append(f'v=$(getprop "{p}" 2>/dev/null); echo "PROP|{p}|$v"')
    for pkg in candidate_hogs:
        lines.append(f'b=$(am get-standby-bucket "{pkg}" 2>/dev/null); echo "BKT|{pkg}|$b"')

    if log:
        log("Capturing Restore Point (all current settings, device_config, props & standby buckets)...")
    raw = adb.shell_script(serial, "\n".join(lines), timeout=60)

    settings_map: Dict[str, Dict[str, str]] = {"global": {}, "system": {}, "secure": {}}
    dc_map: Dict[str, str] = {}
    props_map: Dict[str, str] = {}
    bkt_map: Dict[str, str] = {}

    for raw_line in raw.splitlines():
        parts = raw_line.split("|", 3)
        tag = parts[0]
        if tag == "SET" and len(parts) >= 4:
            ns, k, val = parts[1], parts[2], parts[3].strip()
            settings_map.setdefault(ns, {})[k] = "__UNSET__" if (val == "null" or val == "") else val
        elif tag == "DC" and len(parts) >= 3:
            key, val = parts[1], parts[2].strip()
            dc_map[key] = "__UNSET__" if (val == "null" or val == "") else val
        elif tag == "PROP" and len(parts) >= 3:
            key, val = parts[1], parts[2].strip()
            props_map[key] = val
        elif tag == "BKT" and len(parts) >= 3:
            pkg, val = parts[1], parts[2].strip()
            if val.isdigit():
                bkt_map[pkg] = val

    now = datetime.now()
    safe_model = "".join(c if c.isalnum() or c in "-_" else "_" for c in (model or "android"))
    backup_id = f"backup_{safe_model}_{now.strftime('%Y%m%d_%H%M%S')}"
    out_file = backup_dir / f"{backup_id}.json"

    rp = RestorePoint(
        backup_id=backup_id,
        created_at=now.strftime("%Y-%m-%d %H:%M:%S"),
        label=label,
        serial=serial,
        market_name=market_name,
        model=model,
        oem_family=oem_family,
        settings=settings_map,
        device_config=dc_map,
        props=props_map,
        standby_buckets=bkt_map,
        installed_bloat_snapshot=sorted(candidate_bloat),
        file_path=str(out_file),
    )
    out_file.write_text(json.dumps(asdict(rp), indent=2), encoding="utf-8")
    if log:
        log(f"  Restore Point saved -> {out_file}")
    return rp


def list_restore_points(backup_dir: Path) -> List[RestorePoint]:
    if not backup_dir.exists():
        return []
    items: List[RestorePoint] = []
    for f in sorted(backup_dir.glob("backup_*.json"), reverse=True):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            data["file_path"] = str(f)
            items.append(RestorePoint(**data))
        except Exception:
            continue
    return items


def restore_from_backup(adb: AdbClient, serial: str, rp: RestorePoint, log: LogCallback) -> None:
    """Restore settings, device_config, props, AppOps/buckets, and re-enable backed-up packages."""
    cmds: List[str] = ['echo "=== Restoring Settings Namespaces ==="']
    for ns, kv in rp.settings.items():
        for k, v in kv.items():
            if v == "__UNSET__":
                cmds.append(f'settings delete {ns} "{k}" 2>/dev/null')
            else:
                safe_v = str(v).replace('"', '\\"')
                cmds.append(f'settings put {ns} "{k}" "{safe_v}"')

    cmds.append('echo "=== Restoring device_config Flags ==="')
    for nk, v in rp.device_config.items():
        if "/" not in nk:
            continue
        ns, k = nk.split("/", 1)
        if v == "__UNSET__":
            cmds.append(f'device_config delete {ns} "{k}" 2>/dev/null')
        else:
            cmds.append(f'device_config put {ns} "{k}" "{v}" 2>/dev/null')

    cmds.append('echo "=== Restoring Runtime Properties ==="')
    for p, v in rp.props.items():
        cmds.append(f'setprop "{p}" "{v}" 2>/dev/null')

    if rp.standby_buckets:
        cmds.append('echo "=== Restoring AppOps & Standby Buckets ==="')
        for pkg in rp.standby_buckets:
            cmds.append(f'cmd appops set "{pkg}" RUN_ANY_IN_BACKGROUND default 2>/dev/null')
            cmds.append(f'cmd appops set "{pkg}" RUN_IN_BACKGROUND default 2>/dev/null')
            cmds.append(f'cmd appops set "{pkg}" WAKE_LOCK default 2>/dev/null')
            cmds.append(f'cmd appops set "{pkg}" POST_NOTIFICATION allow 2>/dev/null')
            cmds.append(f'am set-standby-bucket "{pkg}" active 2>/dev/null')

    if rp.installed_bloat_snapshot:
        cmds.append('echo "=== Re-Enabling System Packages from Backup ==="')
        for pkg in rp.installed_bloat_snapshot:
            cmds.append(f'cmd package install-existing "{pkg}" >/dev/null 2>&1')
            cmds.append(f'pm enable --user 0 "{pkg}" >/dev/null 2>&1')

    cmds.append('echo "RESTORE_COMPLETE"')
    log(f"Restoring settings & packages from '{rp.backup_id}'...")
    out = adb.shell_script(serial, "\n".join(cmds), timeout=180)
    for line in out.splitlines():
        if line.strip():
            log(f"  {line.strip()}")
