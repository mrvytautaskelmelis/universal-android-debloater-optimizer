"""Universal Android Debloater & Optimizer — Unified GUI & CLI Entrypoint."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from core.adb_client import AdbClient, AdbError
from core.optimizer import OptimizationConfig, run_full_one_click_optimize
from core.report_generator import export_markdown_report, export_pdf_report
from core.scanner import scan_device


def run_cli(args: argparse.Namespace) -> int:
    try:
        adb = AdbClient()
        devices = adb.require_ready_devices()
    except AdbError as exc:
        print(f"[ERROR]\n{exc}")
        return 1

    serial = args.serial or devices[0].serial
    print(f"[+] Connected: {serial}")
    before = scan_device(adb, serial, include_security_scan=True)
    print(
        f"    {before.oem_family} | {before.market_name} ({before.model}) | {before.ui_version} | "
        f"RAM {before.ram_avail_gb}/{before.ram_total_gb} GB | Swap {before.swap_total_gb} GB | "
        f"Bat {before.battery_level}% ({before.battery_health_label}, {before.battery_temp_c}C) | "
        f"CoreBloat={len(before.core_bloat)} | Uncompiled={len(before.uncompiled_key_apps)} | "
        f"Security={len(before.security_findings)}"
    )

    if args.scan_only:
        return 0

    if args.optimize:
        cfg = OptimizationConfig(dns_provider=args.dns)
        res, after = run_full_one_click_optimize(adb, before, cfg, print)
        if args.pdf:
            out_dir = Path(__file__).resolve().parent / "reports"
            pdf = export_pdf_report(out_dir, before, after, res)
            md = export_markdown_report(out_dir, before, after, res)
            print(f"[+] PDF Report: {pdf}")
            print(f"[+] MD  Report: {md}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Universal Android Debloater & Optimizer (Xiaomi, Samsung, Huawei)")
    parser.add_argument("--cli", action="store_true", help="Run in headless CLI mode instead of PyQt6 GUI")
    parser.add_argument("--scan-only", action="store_true", help="Read-only hardware, bloat & security scan")
    parser.add_argument("--optimize", action="store_true", help="Run One-Click optimization in CLI mode")
    parser.add_argument("--pdf", action="store_true", help="Generate Before/After PDF + Markdown report in CLI mode")
    parser.add_argument("--dns", default="dns.adguard-dns.com", help="Private DNS host (or 'auto')")
    parser.add_argument("--serial", default="", help="Specific ADB device serial")
    args = parser.parse_args()

    if args.cli or args.scan_only or args.optimize:
        return run_cli(args)

    from ui.main_window import launch_gui

    return launch_gui()


if __name__ == "__main__":
    sys.exit(main())
