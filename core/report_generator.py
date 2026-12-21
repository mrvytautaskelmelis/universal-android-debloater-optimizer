"""Before & After Optimization + Security Report Generator (PDF, Markdown, JSON)."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
import json
from pathlib import Path
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .optimizer import OptimizationResult
from .scanner import DeviceSnapshot


def _fmt_delta(before_val: float, after_val: float, unit: str = "", higher_is_better: bool = True) -> str:
    diff = after_val - before_val
    if abs(diff) < 0.005:
        return "No change"
    sign = "+" if diff > 0 else ""
    good = (diff > 0) if higher_is_better else (diff < 0)
    tag = "Improved" if good else "Changed"
    return f"{sign}{diff:.2f}{unit} ({tag})"


def _report_base_name(snap: DeviceSnapshot) -> str:
    model_slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in (snap.model or "device"))
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"Optimization_Report_{model_slug}_{ts}"


def export_markdown_report(
    output_dir: Path,
    before: DeviceSnapshot,
    after: DeviceSnapshot,
    result: Optional[OptimizationResult] = None,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / f"{_report_base_name(after)}.md"
    res = result or OptimizationResult()

    lines = [
        f"# Android Optimization & Security Report — {after.market_name} ({after.model})",
        f"- **Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Device:** `{after.oem_family}` | `{after.ui_version}` | Android `{after.android_version}` (SDK `{after.sdk_version}`) | Chipset `{after.chipset_family}` (`{after.hardware_raw}`)",
        f"- **Serial:** `{after.serial}`",
        "",
        "## Before vs After Telemetry",
        "| Metric | Before | After | Delta |",
        "|---|---:|---:|---|",
        f"| RAM Available | {before.ram_avail_gb} / {before.ram_total_gb} GB | {after.ram_avail_gb} / {after.ram_total_gb} GB | {_fmt_delta(before.ram_avail_gb, after.ram_avail_gb, ' GB', True)} |",
        f"| Swap / Ext RAM | {before.swap_total_gb} GB (flag={before.ext_ram_flag}) | {after.swap_total_gb} GB (flag={after.ext_ram_flag}) | - |",
        f"| CPU Usage / Load | {before.cpu_usage_pct}% ({before.cpu_load_avg}) | {after.cpu_usage_pct}% ({after.cpu_load_avg}) | {_fmt_delta(before.cpu_usage_pct, after.cpu_usage_pct, '%', False)} |",
        f"| Display Refresh | {before.cur_refresh_rate} / {before.max_refresh_rate} Hz | {after.cur_refresh_rate} / {after.max_refresh_rate} Hz | {_fmt_delta(before.cur_refresh_rate, after.cur_refresh_rate, ' Hz', True)} |",
        f"| Storage (/data) | {before.storage_summary} | {after.storage_summary} | - |",
        f"| GPU Renderer | {before.hwui_renderer} (latch={before.latch_unsignaled}) | {after.hwui_renderer} (latch={after.latch_unsignaled}) | Stability-checked |",
        f"| Cached Freezer | {before.cached_apps_freezer} | {after.cached_apps_freezer} | - |",
        f"| Private DNS | {before.private_dns_display} | {after.private_dns_display} | - |",
        f"| Ping (1.1.1.1 / GW) | {before.dns_1111_ping_ms} / {before.gateway_ping_ms} | {after.dns_1111_ping_ms} / {after.gateway_ping_ms} | - |",
        f"| Core Bloat Detected | {len(before.core_bloat)} | {len(after.core_bloat)} | {_fmt_delta(len(before.core_bloat), len(after.core_bloat), '', False)} |",
        f"| Uncompiled Key Apps | {len(before.uncompiled_key_apps)} | {len(after.uncompiled_key_apps)} | {_fmt_delta(len(before.uncompiled_key_apps), len(after.uncompiled_key_apps), '', False)} |",
        "",
        "## Battery Health",
        f"- Level: `{after.battery_level}%` | Health: `{after.battery_health_label}` | Temp: `{after.battery_temp_c} C` | Voltage: `{after.battery_voltage_mv} mV` | Cycles: `{after.battery_cycles}`",
        f"- Learned / Estimated Capacity: `{after.battery_learned_mah or 'N/A'} mAh`",
        "",
        "## Security & Malware Audit",
    ]
    for f in after.security_findings:
        lines.append(f"- **[{f.severity}] {f.category}** (`{f.target}`): {f.detail}")

    lines.extend([
        "",
        "## Applied Actions",
        f"- Uninstalled packages ({len(res.uninstalled_packages)}): {', '.join(res.uninstalled_packages) or 'None'}",
        f"- Disabled packages ({len(res.disabled_packages)}): {', '.join(res.disabled_packages) or 'None'}",
        f"- Compiled to ARM64 `-m speed` ({len(res.compiled_packages)}): {', '.join(res.compiled_packages) or 'None'}",
        f"- Background clamped (Notifications ON): {', '.join(res.clamped_keep_notif) or 'None'}",
        f"- Background clamped (Strict): {', '.join(res.clamped_strict) or 'None'}",
        "",
        "## Recommended Next Steps",
    ])
    for i, inst in enumerate(res.instructions, 1):
        lines.append(f"{i}. {inst}")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path


def export_json_report(
    output_dir: Path,
    before: DeviceSnapshot,
    after: DeviceSnapshot,
    result: Optional[OptimizationResult] = None,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{_report_base_name(after)}.json"
    b_dict = asdict(before)
    a_dict = asdict(after)
    b_dict["installed_packages"] = sorted(before.installed_packages)
    a_dict["installed_packages"] = sorted(after.installed_packages)
    payload = {
        "generated_at": datetime.now().isoformat(),
        "before": b_dict,
        "after": a_dict,
        "result": asdict(result) if result else {},
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return json_path


def export_pdf_report(
    output_dir: Path,
    before: DeviceSnapshot,
    after: DeviceSnapshot,
    result: Optional[OptimizationResult] = None,
) -> Path:
    """Render a styled multi-section Before & After PDF report via ReportLab."""
    output_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = output_dir / f"{_report_base_name(after)}.pdf"
    res = result or OptimizationResult()

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleCustom",
        parent=styles["Title"],
        fontSize=17,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    h2_style = ParagraphStyle(
        "H2Custom",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "BodyCustom",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor("#1E293B"),
    )

    story = []
    story.append(Paragraph(f"Universal Android Optimizer Report — {after.market_name} ({after.model})", title_style))
    story.append(
        Paragraph(
            f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; "
            f"<b>OEM:</b> {after.oem_family} ({after.ui_version}) &nbsp;|&nbsp; "
            f"<b>Android:</b> {after.android_version} (SDK {after.sdk_version})<br/>"
            f"<b>Chipset:</b> {after.chipset_family} ({after.hardware_raw}) &nbsp;|&nbsp; "
            f"<b>Serial:</b> {after.serial} &nbsp;|&nbsp; "
            f"<b>Region:</b> {after.rom_region}",
            body_style,
        )
    )
    story.append(Spacer(1, 6))

    # 1. Before vs After Comparison Table
    story.append(Paragraph("1. Before vs. After Performance & System Comparison", h2_style))
    rows = [
        ["Metric", "Before", "After", "Improvement / Delta"],
        ["RAM Available", f"{before.ram_avail_gb} / {before.ram_total_gb} GB", f"{after.ram_avail_gb} / {after.ram_total_gb} GB", _fmt_delta(before.ram_avail_gb, after.ram_avail_gb, " GB", True)],
        ["Swap / Memory Ext.", f"{before.swap_total_gb} GB (flag={before.ext_ram_flag})", f"{after.swap_total_gb} GB (flag={after.ext_ram_flag})", "Turn Off in Settings if > 0 GB" if after.swap_total_gb > 0.5 else "Zero Swap Overhead"],
        ["CPU Load / Temp", f"{before.cpu_usage_pct}% ({before.cpu_temp_c} C)", f"{after.cpu_usage_pct}% ({after.cpu_temp_c} C)", _fmt_delta(before.cpu_usage_pct, after.cpu_usage_pct, "%", False)],
        ["Display Refresh Rate", f"{before.cur_refresh_rate} / {before.max_refresh_rate} Hz", f"{after.cur_refresh_rate} / {after.max_refresh_rate} Hz", _fmt_delta(before.cur_refresh_rate, after.cur_refresh_rate, " Hz", True)],
        ["Storage (/data)", before.storage_summary, after.storage_summary, "Trimmed & fstrim"],
        ["GPU HWUI Renderer", f"{before.hwui_renderer} (latch={before.latch_unsignaled})", f"{after.hwui_renderer} (latch={after.latch_unsignaled})", "Mali Guard Applied" if after.is_mediatek_mali else "Tuned"],
        ["Cached Apps Freezer", before.cached_apps_freezer, after.cached_apps_freezer, "Reboot activates if changed"],
        ["ART UFFD GC / IORap", f"{before.uffd_gc} / {before.iorap}", f"{after.uffd_gc} / {after.iorap}", "Reboot activates"],
        ["Private DNS", before.private_dns_display, after.private_dns_display, "Low-latency / Ad-block DNS"],
        ["Internet Ping (1.1.1.1)", before.dns_1111_ping_ms, after.dns_1111_ping_ms, f"GW: {after.gateway_ping_ms}"],
        ["Core Bloat Remaining", str(len(before.core_bloat)), str(len(after.core_bloat)), f"Removed {len(res.uninstalled_packages) + len(res.disabled_packages)} pkg(s)"],
        ["Uncompiled Key Apps", str(len(before.uncompiled_key_apps)), str(len(after.uncompiled_key_apps)), f"Compiled {len(res.compiled_packages)} pkg(s) (-m speed)"],
    ]

    table = Table(rows, colWidths=[38 * mm, 45 * mm, 45 * mm, 52 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(table)

    # 2. Battery Health
    story.append(Paragraph("2. Battery Health & Thermal Snapshot", h2_style))
    bat_text = (
        f"<b>Charge Level:</b> {after.battery_level}% &nbsp;|&nbsp; "
        f"<b>Health Status:</b> {after.battery_health_label} &nbsp;|&nbsp; "
        f"<b>Temperature:</b> {after.battery_temp_c} °C &nbsp;|&nbsp; "
        f"<b>Voltage:</b> {after.battery_voltage_mv} mV &nbsp;|&nbsp; "
        f"<b>Cycles:</b> {after.battery_cycles}<br/>"
        f"<b>Learned Capacity:</b> {after.battery_learned_mah or 'N/A'} mAh &nbsp;|&nbsp; "
        f"<b>Estimated Health:</b> {f'{after.battery_health_pct}%' if after.battery_health_pct else 'N/A'}"
    )
    story.append(Paragraph(bat_text, body_style))

    # 3. Security & Integrity Scan
    story.append(Paragraph("3. Security, Adware & Integrity Audit", h2_style))
    sec_rows = [["Severity", "Category", "Target", "Details"]]
    for f in after.security_findings[:15]:
        sec_rows.append([f.severity, f.category, f.target[:34], Paragraph(f.detail, body_style)])
    sec_table = Table(sec_rows, colWidths=[20 * mm, 36 * mm, 48 * mm, 76 * mm])
    sec_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(sec_table)

    # 4. Actions Summary & Next Steps
    story.append(Paragraph("4. Applied Optimizations & Removed Bloat", h2_style))
    removed_all = res.uninstalled_packages + res.disabled_packages
    story.append(
        Paragraph(
            f"<b>Removed/Disabled Bloat ({len(removed_all)}):</b> {', '.join(removed_all) or 'None'}<br/><br/>"
            f"<b>Compiled to Native ARM64 -m speed ({len(res.compiled_packages)}):</b> {', '.join(res.compiled_packages) or 'None'}<br/><br/>"
            f"<b>Background Clamped (Notifs Kept):</b> {', '.join(res.clamped_keep_notif) or 'None'} &nbsp;|&nbsp; "
            f"<b>Strict Clamped:</b> {', '.join(res.clamped_strict) or 'None'}",
            body_style,
        )
    )

    if res.instructions:
        story.append(Paragraph("5. Required Post-Optimization User Steps", h2_style))
        for idx, step in enumerate(res.instructions, 1):
            story.append(Paragraph(f"{idx}. {step}", body_style))

    doc.build(story)
    return pdf_path
