"""Universal Android Debloater & Optimizer (Xiaomi, Samsung, Huawei & AOSP) — Desktop GUI."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from typing import Callable, List, Optional, Set

from PyQt6.QtCore import Qt, QThread, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.adb_client import AdbClient, AdbDeviceInfo, AdbError, SAMSUNG_USB_DRIVER_URL
from core.backup_restore import RestorePoint, capture_restore_point, list_restore_points, restore_from_backup
from core.catalogs import KEEP_SAFE_APP_GROUPS
from core.optimizer import (
    OptimizationConfig,
    OptimizationResult,
    apply_background_clamping,
    apply_network_optimization,
    apply_post_reboot_boost,
    apply_selected_hidden_gems,
    apply_speed_optimization,
    compile_arm64_and_trim,
    debloat_packages,
    export_post_reboot_bat,
    restore_package,
    run_full_one_click_optimize,
)
from core.report_generator import export_json_report, export_markdown_report, export_pdf_report
from core.scanner import DeviceSnapshot, HiddenGem, scan_device


APP_STYLESHEET = """
QMainWindow, QDialog {
    background-color: #0B1120;
    color: #E2E8F0;
}
QWidget {
    color: #E2E8F0;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 10pt;
}
QFrame#HeaderCard, QFrame#KpiCard, QGroupBox {
    background-color: #111827;
    border: 1px solid #1E293B;
    border-radius: 10px;
}
QGroupBox {
    margin-top: 12px;
    padding-top: 14px;
    font-weight: bold;
    color: #93C5FD;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}
QPushButton {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 7px;
    padding: 7px 14px;
    color: #F8FAFC;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #334155;
    border-color: #475569;
}
QPushButton:disabled {
    background-color: #0F172A;
    color: #64748B;
}
QPushButton#OneClickBtn {
    background-color: #2563EB;
    border: 1px solid #3B82F6;
    font-size: 11pt;
    padding: 10px 20px;
}
QPushButton#OneClickBtn:hover {
    background-color: #1D4ED8;
}
QPushButton#DangerBtn {
    background-color: #991B1B;
    border: 1px solid #DC2626;
}
QPushButton#DangerBtn:hover {
    background-color: #B91C1C;
}
QPushButton#SuccessBtn {
    background-color: #065F46;
    border: 1px solid #10B981;
}
QPushButton#SuccessBtn:hover {
    background-color: #047857;
}
QTabWidget::pane {
    border: 1px solid #1E293B;
    background-color: #0F172A;
    border-radius: 8px;
}
QTabBar::tab {
    background-color: #111827;
    border: 1px solid #1E293B;
    padding: 8px 14px;
    margin-right: 4px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    color: #94A3B8;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #1E293B;
    color: #60A5FA;
    border-bottom: 2px solid #3B82F6;
}
QListWidget, QTableWidget, QTextEdit, QLineEdit, QComboBox {
    background-color: #090E1A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    padding: 4px;
    color: #E2E8F0;
}
QHeaderView::section {
    background-color: #1E293B;
    color: #93C5FD;
    padding: 6px;
    border: none;
    font-weight: bold;
}
"""


class WorkerThread(QThread):
    """Background worker so ADB operations never freeze the PyQt6 UI."""

    log_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(object)
    error_signal = pyqtSignal(str)

    def __init__(self, fn: Callable, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs

    def run(self) -> None:
        try:
            res = self.fn(*self.args, **self.kwargs)
            self.finished_signal.emit(res)
        except Exception as exc:
            self.error_signal.emit(str(exc))


class KeepSafeDialog(QDialog):
    """Interactive confirmation modal before One-Click Optimize runs."""

    def __init__(self, snap: DeviceSnapshot, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.snap = snap
        self.setWindowTitle("One-Click Full Optimize — Keep-Safe & Options")
        self.resize(620, 620)
        layout = QVBoxLayout(self)

        intro = QLabel(
            f"<b>Target Device:</b> {snap.market_name} ({snap.model}) — {snap.oem_family} / {snap.ui_version}<br/>"
            "Essential OS files, Photos/Gallery, Camera, and checked app groups below are <b>protected and never deleted</b>."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        keep_box = QGroupBox("1. Keep These Apps & Files Safe (Never Uninstall / Restrict Notifications)")
        keep_layout = QVBoxLayout(keep_box)
        self.group_checks: dict[str, QCheckBox] = {}
        for group_name in KEEP_SAFE_APP_GROUPS:
            cb = QCheckBox(group_name)
            cb.setChecked(True)
            self.group_checks[group_name] = cb
            keep_layout.addWidget(cb)
        layout.addWidget(keep_box)

        opt_box = QGroupBox("2. Optimization Pipeline Options")
        opt_layout = QVBoxLayout(opt_box)

        self.cb_debloat = QCheckBox(f"Remove {len(snap.core_bloat)} detected Core Ads, Telemetry & OEM Bloat packages")
        self.cb_debloat.setChecked(True)
        opt_layout.addWidget(self.cb_debloat)

        self.cb_speed = QCheckBox(
            f"Apply Speed, {snap.max_refresh_rate}Hz Display, 0.25x Animations, UFFD GC, IORap & Freezer tweaks"
        )
        self.cb_speed.setChecked(True)
        opt_layout.addWidget(self.cb_speed)

        self.cb_lock_hz = QCheckBox(f"Lock {snap.max_refresh_rate} Hz permanently (uncheck = adaptive up to {snap.max_refresh_rate} Hz)")
        self.cb_lock_hz.setChecked(False)
        opt_layout.addWidget(self.cb_lock_hz)

        self.cb_vulkan = QCheckBox("Experimental Vulkan HWUI (SkiaVK) — disabled automatically on MediaTek Mali GPUs")
        self.cb_vulkan.setChecked(False)
        if snap.is_mediatek_mali:
            self.cb_vulkan.setEnabled(False)
            self.cb_vulkan.setText(
                "MediaTek Mali GPU detected -> SkiaGL enforced automatically (prevents TikTok/Instagram green tearing)"
            )
        opt_layout.addWidget(self.cb_vulkan)

        self.cb_network = QCheckBox("Apply Wi-Fi Booster (no router needed), 5G QoS & Private DNS")
        self.cb_network.setChecked(True)
        opt_layout.addWidget(self.cb_network)

        dns_row = QHBoxLayout()
        dns_row.addWidget(QLabel("Private DNS:"))
        self.dns_combo = QComboBox()
        self.dns_combo.addItem("dns.adguard-dns.com (Block In-App Ads + Encrypted DNS)", "dns.adguard-dns.com")
        self.dns_combo.addItem("one.one.one.one (Cloudflare Fastest Latency)", "one.one.one.one")
        self.dns_combo.addItem("Automatic / System Default", "auto")
        dns_row.addWidget(self.dns_combo)
        opt_layout.addLayout(dns_row)

        self.cb_clamp = QCheckBox("Clamp heavy background hogs (keep notifications ON for Facebook/Instagram/TikTok)")
        self.cb_clamp.setChecked(True)
        opt_layout.addWidget(self.cb_clamp)

        self.cb_compile = QCheckBox("Trim caches, UFS fstrim & ARM64 native -m speed compilation for key apps")
        self.cb_compile.setChecked(True)
        opt_layout.addWidget(self.cb_compile)

        self.cb_dexopt = QCheckBox("Also run full system bg-dexopt-job (adds ~45-90s)")
        self.cb_dexopt.setChecked(False)
        opt_layout.addWidget(self.cb_dexopt)

        layout.addWidget(opt_box)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Start Full Optimization")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def build_config(self) -> OptimizationConfig:
        keep_pkgs: Set[str] = set()
        for name, cb in self.group_checks.items():
            if cb.isChecked():
                keep_pkgs.update(KEEP_SAFE_APP_GROUPS[name])
        return OptimizationConfig(
            keep_safe_packages=keep_pkgs,
            debloat_core=self.cb_debloat.isChecked(),
            apply_speed_boost=self.cb_speed.isChecked(),
            lock_max_hz=self.cb_lock_hz.isChecked(),
            allow_experimental_vulkan=self.cb_vulkan.isChecked(),
            apply_network_boost=self.cb_network.isChecked(),
            dns_provider=self.dns_combo.currentData(),
            clamp_background_hogs=self.cb_clamp.isChecked(),
            compile_arm64_and_trim=self.cb_compile.isChecked(),
            run_bg_dexopt=self.cb_dexopt.isChecked(),
        )


class WirelessAdbDialog(QDialog):
    """Quick Wi-Fi ADB pair & connect dialog (works with zero USB drivers)."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Connect via Wireless ADB (Zero USB Drivers Required)")
        self.resize(520, 320)
        layout = QVBoxLayout(self)

        guide = QLabel(
            "1. Connect your phone & PC to the same Wi-Fi network.\n"
            "2. On your phone: Settings -> Developer options -> Wireless debugging -> ON.\n"
            "3. First time connecting? Tap 'Pair device with pairing code' and enter the Pairing IP:Port + 6-digit code below.\n"
            "4. Always enter the main IP address & Port shown on the Wireless debugging screen."
        )
        guide.setWordWrap(True)
        guide.setStyleSheet("color: #CBD5E1;")
        layout.addWidget(guide)

        grid = QGridLayout()
        grid.addWidget(QLabel("Main IP:Port (required):"), 0, 0)
        self.ed_connect = QLineEdit()
        self.ed_connect.setPlaceholderText("e.g. 192.168.1.50:39421")
        grid.addWidget(self.ed_connect, 0, 1)

        grid.addWidget(QLabel("Pairing IP:Port (first time):"), 1, 0)
        self.ed_pair_addr = QLineEdit()
        self.ed_pair_addr.setPlaceholderText("Optional: e.g. 192.168.1.50:42109")
        grid.addWidget(self.ed_pair_addr, 1, 1)

        grid.addWidget(QLabel("6-Digit Pairing Code:"), 2, 0)
        self.ed_pair_code = QLineEdit()
        self.ed_pair_code.setPlaceholderText("Optional: e.g. 482910")
        grid.addWidget(self.ed_pair_code, 2, 1)
        layout.addLayout(grid)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Pair & Connect")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class MainWindow(QMainWindow):
    def __init__(self, initial_oem_filter: str = "Auto", auto_scan: bool = True):
        super().__init__()
        self.setWindowTitle("Universal Android Debloater & Optimizer — Xiaomi | Samsung | Huawei")
        self.resize(1220, 840)

        self.project_root = Path(__file__).resolve().parent.parent
        self.reports_dir = self.project_root / "reports"
        self.scripts_dir = self.project_root / "generated_scripts"
        self.backups_dir = self.project_root / "backups"

        self.adb: Optional[AdbClient] = None
        self.devices: List[AdbDeviceInfo] = []
        self.current_serial: Optional[str] = None
        self.before_snapshot: Optional[DeviceSnapshot] = None
        self.latest_snapshot: Optional[DeviceSnapshot] = None
        self.last_result: Optional[OptimizationResult] = None
        self.worker: Optional[WorkerThread] = None

        self._build_ui()
        self.setStyleSheet(APP_STYLESHEET)

        if auto_scan:
            QTimer.singleShot(150, lambda: self.scan_connected_devices(auto_select_filter=initial_oem_filter))

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self.worker and self.worker.isRunning():
            self.worker.requestInterruption()
            if not self.worker.wait(1500):
                self.worker.terminate()
                self.worker.wait(500)
        super().closeEvent(event)

    # ------------------------------------------------------------------ UI Build
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        # Top Device & Quick-Action Bar
        header = QFrame()
        header.setObjectName("HeaderCard")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(12, 10, 12, 10)

        left_col = QVBoxLayout()
        self.title_lbl = QLabel("Universal Android Debloater & Optimizer")
        self.title_lbl.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        self.device_subtitle_lbl = QLabel("Scanning for Xiaomi, Samsung, Huawei, or Android devices over ADB...")
        self.device_subtitle_lbl.setStyleSheet("color: #94A3B8;")
        left_col.addWidget(self.title_lbl)
        left_col.addWidget(self.device_subtitle_lbl)
        h_layout.addLayout(left_col, stretch=3)

        right_col = QHBoxLayout()
        self.oem_combo = QComboBox()
        self.oem_combo.addItems(["Auto-Detect OEM", "Xiaomi / HyperOS", "Samsung / One UI", "Huawei / EMUI"])
        self.device_combo = QComboBox()
        self.device_combo.setMinimumWidth(220)
        self.device_combo.activated.connect(self._on_device_selected)
        self.btn_scan = QPushButton("Re-Scan Phone")
        self.btn_scan.clicked.connect(lambda: self.scan_connected_devices())

        self.btn_wireless = QPushButton("Wireless ADB")
        self.btn_wireless.setToolTip("Connect over Wi-Fi without installing Samsung/OEM USB drivers")
        self.btn_wireless.clicked.connect(self.on_wireless_adb)

        self.btn_one_click = QPushButton("1-CLICK FULL OPTIMIZE")
        self.btn_one_click.setObjectName("OneClickBtn")
        self.btn_one_click.clicked.connect(self.on_one_click_optimize)

        right_col.addWidget(self.oem_combo)
        right_col.addWidget(self.device_combo)
        right_col.addWidget(self.btn_scan)
        right_col.addWidget(self.btn_wireless)
        right_col.addWidget(self.btn_one_click)
        h_layout.addLayout(right_col, stretch=2)
        root.addWidget(header)

        # Splitter between Main Tabs and Live Console Log
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.tabs = QTabWidget()
        splitter.addWidget(self.tabs)

        self._build_dashboard_tab()
        self._build_debloat_tab()
        self._build_speed_tab()
        self._build_hidden_gems_tab()
        self._build_network_tab()
        self._build_compile_tab()
        self._build_security_tab()
        self._build_reports_tab()

        log_frame = QGroupBox("Live Execution Log & Instructions")
        log_layout = QVBoxLayout(log_frame)
        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumHeight(190)
        log_layout.addWidget(self.log_box)
        splitter.addWidget(log_frame)
        splitter.setSizes([580, 180])

        root.addWidget(splitter, stretch=1)

    def _make_kpi_card(self, title: str) -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setObjectName("KpiCard")
        v = QVBoxLayout(card)
        t = QLabel(title)
        t.setStyleSheet("color: #94A3B8; font-size: 9pt;")
        val = QLabel("--")
        val.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        val.setStyleSheet("color: #F8FAFC;")
        val.setWordWrap(True)
        v.addWidget(t)
        v.addWidget(val)
        return card, val

    def _build_dashboard_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        grid = QGridLayout()
        self.kpi_cards: dict[str, QLabel] = {}
        titles = [
            ("device", "Device & OS"),
            ("chipset", "SoC & GPU Renderer"),
            ("ram", "RAM & Swap (Ext RAM)"),
            ("battery", "Battery Health & Temp"),
            ("cpu", "CPU Usage & Load"),
            ("display", "Refresh Rate & Animations"),
            ("storage", "Storage (/data)"),
            ("network", "Wi-Fi, DNS & Ping"),
        ]
        for idx, (key, label) in enumerate(titles):
            card, lbl = self._make_kpi_card(label)
            self.kpi_cards[key] = lbl
            grid.addWidget(card, idx // 4, idx % 4)
        layout.addLayout(grid)

        lower = QHBoxLayout()
        adv_box = QGroupBox("Smart Diagnostics & Recommendations")
        adv_l = QVBoxLayout(adv_box)
        self.advisories_list = QListWidget()
        adv_l.addWidget(self.advisories_list)
        lower.addWidget(adv_box, 1)

        proc_box = QGroupBox("Top RAM / CPU Processes")
        proc_l = QVBoxLayout(proc_box)
        self.procs_box = QTextEdit()
        self.procs_box.setReadOnly(True)
        proc_l.addWidget(self.procs_box)
        lower.addWidget(proc_box, 1)

        layout.addLayout(lower, 1)
        self.tabs.addTab(tab, "Dashboard & Health")

    def _build_debloat_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        top_bar = QHBoxLayout()
        self.debloat_filter = QLineEdit()
        self.debloat_filter.setPlaceholderText("Filter detected bloat packages...")
        self.debloat_filter.textChanged.connect(self._filter_bloat_lists)
        btn_sel_core = QPushButton("Check All Core Bloat")
        btn_sel_core.clicked.connect(lambda: self._set_all_checks(self.core_bloat_list, True))
        btn_clr_core = QPushButton("Uncheck All")
        btn_clr_core.clicked.connect(lambda: self._set_all_checks(self.core_bloat_list, False))
        btn_remove = QPushButton("Uninstall / Disable Checked")
        btn_remove.setObjectName("DangerBtn")
        btn_remove.clicked.connect(self.on_debloat_selected)
        top_bar.addWidget(self.debloat_filter, 2)
        top_bar.addWidget(btn_sel_core)
        top_bar.addWidget(btn_clr_core)
        top_bar.addWidget(btn_remove)
        layout.addLayout(top_bar)

        lists_row = QHBoxLayout()
        core_box = QGroupBox("Detected Core Ads, Telemetry & OEM Bloat (Safe to Remove)")
        core_l = QVBoxLayout(core_box)
        self.core_bloat_list = QListWidget()
        core_l.addWidget(self.core_bloat_list)
        lists_row.addWidget(core_box)

        opt_box = QGroupBox("Optional OEM / Google Apps (Unchecked by Default)")
        opt_l = QVBoxLayout(opt_box)
        self.opt_bloat_list = QListWidget()
        opt_l.addWidget(self.opt_bloat_list)
        lists_row.addWidget(opt_box)
        layout.addLayout(lists_row, 1)

        restore_box = QGroupBox("Restore a Removed / Disabled System Package")
        r_layout = QHBoxLayout(restore_box)
        self.restore_input = QLineEdit()
        self.restore_input.setPlaceholderText("Exact package name (e.g. com.miui.player, com.samsung.android.bixby.agent, com.huawei.browser)")
        btn_restore = QPushButton("Restore Package")
        btn_restore.setObjectName("SuccessBtn")
        btn_restore.clicked.connect(self.on_restore_package)
        r_layout.addWidget(self.restore_input, 1)
        r_layout.addWidget(btn_restore)
        layout.addWidget(restore_box)

        self.tabs.addTab(tab, "Debloater & Restore")

    def _build_speed_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        g1 = QGroupBox("Display, CPU/Thermal Scheduler, GPU & ART Optimizer")
        l1 = QVBoxLayout(g1)
        self.speed_lock_hz = QCheckBox("Lock maximum refresh rate permanently (e.g. 120 Hz / 144 Hz)")
        self.speed_mali_vk = QCheckBox("Experimental Vulkan HWUI (SkiaVK) — blocked on MediaTek Mali GPUs to keep TikTok/IG clean")
        btn_speed = QPushButton("Apply Full Speed & Smoothness Tweaks")
        btn_speed.setObjectName("OneClickBtn")
        btn_speed.clicked.connect(self.on_apply_speed_only)

        btn_post_boot = QPushButton("Apply Post-Reboot Runtime Boost Now")
        btn_post_boot.clicked.connect(self.on_apply_post_reboot)

        btn_export_bat = QPushButton("Export Clickable Post-Reboot .BAT Script")
        btn_export_bat.clicked.connect(self.on_export_bat)

        l1.addWidget(self.speed_lock_hz)
        l1.addWidget(self.speed_mali_vk)
        row = QHBoxLayout()
        row.addWidget(btn_speed)
        row.addWidget(btn_post_boot)
        row.addWidget(btn_export_bat)
        l1.addLayout(row)
        layout.addWidget(g1)

        g2 = QGroupBox("Background Hog Clamping (Keep Notifications ON vs. Strict Restrict)")
        l2 = QVBoxLayout(g2)
        self.hogs_info_lbl = QLabel("Scan device to list heavy background social/shopping apps.")
        self.hogs_info_lbl.setWordWrap(True)
        btn_clamp = QPushButton("Apply Safe Background Clamping Now")
        btn_clamp.clicked.connect(self.on_clamp_hogs)
        l2.addWidget(self.hogs_info_lbl)
        l2.addWidget(btn_clamp)
        layout.addWidget(g2)
        layout.addStretch(1)

        self.tabs.addTab(tab, "Speed, GPU & Background")

    def _build_hidden_gems_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        top = QHBoxLayout()
        top.addWidget(QLabel("Hidden OS / ROM / ART / GPU / Scheduler Gems auto-discovered on your device:"))
        btn_apply_gems = QPushButton("Apply Checked Hidden Gems")
        btn_apply_gems.setObjectName("OneClickBtn")
        btn_apply_gems.clicked.connect(self.on_apply_hidden_gems)
        top.addWidget(btn_apply_gems)
        layout.addLayout(top)

        self.gems_table = QTableWidget(0, 5)
        self.gems_table.setHorizontalHeaderLabels(["Apply", "Category", "Hidden Gem", "Current -> Target", "Benefit"])
        self.gems_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.gems_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.gems_table)

        self.tabs.addTab(tab, "Hidden Gems Finder")

    def _build_network_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        g = QGroupBox("Phone-Side Wi-Fi Booster (No Router Needed), 5G Priority & Encrypted DNS")
        v = QVBoxLayout(g)
        self.net_status_lbl = QLabel("Run a scan to inspect RSSI, link speed, Wi-Fi power-save, Private DNS & ping.")
        self.net_status_lbl.setWordWrap(True)
        v.addWidget(self.net_status_lbl)

        row = QHBoxLayout()
        row.addWidget(QLabel("Select Private DNS:"))
        self.net_dns_combo = QComboBox()
        self.net_dns_combo.addItem("dns.adguard-dns.com (AdGuard Ad-Block)", "dns.adguard-dns.com")
        self.net_dns_combo.addItem("one.one.one.one (Cloudflare Low Latency)", "one.one.one.one")
        self.net_dns_combo.addItem("Automatic / Off", "auto")
        btn_net = QPushButton("Apply Wi-Fi, 5G QoS & DNS Optimization")
        btn_net.setObjectName("OneClickBtn")
        btn_net.clicked.connect(self.on_apply_network)
        row.addWidget(self.net_dns_combo, 1)
        row.addWidget(btn_net)
        v.addLayout(row)

        layout.addWidget(g)
        layout.addStretch(1)
        self.tabs.addTab(tab, "Wi-Fi, 5G & DNS")

    def _build_compile_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        g = QGroupBox("ARM64 Native Compilation (-m speed), Cache Trim & Flash TRIM")
        v = QVBoxLayout(g)
        self.compile_status_lbl = QLabel("Uncompiled apps will appear after scan.")
        self.compile_status_lbl.setWordWrap(True)
        self.compile_bg_dexopt = QCheckBox("Also run full system cmd package bg-dexopt-job after compiling key apps")
        btn_comp = QPushButton("Run Cache Trim, sm fstrim & ARM64 -m speed Compilation")
        btn_comp.setObjectName("OneClickBtn")
        btn_comp.clicked.connect(self.on_compile_trim)
        v.addWidget(self.compile_status_lbl)
        v.addWidget(self.compile_bg_dexopt)
        v.addWidget(btn_comp)
        layout.addWidget(g)
        layout.addStretch(1)
        self.tabs.addTab(tab, "ARM64 Compile & Storage")

    def _build_security_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        top = QHBoxLayout()
        top.addWidget(QLabel("Deep Threat, Adware Dropper, Dangerous Permission, Sideload & Crash-History Audit"))
        btn_sec_remove = QPushButton("Uninstall / Disable Selected Finding")
        btn_sec_remove.setObjectName("DangerBtn")
        btn_sec_remove.clicked.connect(self.on_remove_security_target)
        top.addWidget(btn_sec_remove)
        layout.addLayout(top)

        self.sec_table = QTableWidget(0, 4)
        self.sec_table.setHorizontalHeaderLabels(["Severity", "Category", "Package / Target", "Details"])
        self.sec_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.sec_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.sec_table)

        self.tabs.addTab(tab, "Security & Virus Scan")

    def _build_reports_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        g = QGroupBox("Before vs. After Reports & Device Controls")
        v = QVBoxLayout(g)
        self.report_info_lbl = QLabel(
            "Reports compare your initial auto-scan baseline against the latest post-optimization telemetry."
        )
        self.report_info_lbl.setWordWrap(True)
        v.addWidget(self.report_info_lbl)

        row = QHBoxLayout()
        btn_pdf = QPushButton("Generate PDF Comparison Report")
        btn_pdf.setObjectName("OneClickBtn")
        btn_pdf.clicked.connect(lambda: self.on_export_report("pdf"))
        btn_md = QPushButton("Export Markdown Report")
        btn_md.clicked.connect(lambda: self.on_export_report("md"))
        btn_json = QPushButton("Export JSON Snapshot")
        btn_json.clicked.connect(lambda: self.on_export_report("json"))
        btn_reboot = QPushButton("Reboot Phone Now")
        btn_reboot.setObjectName("DangerBtn")
        btn_reboot.clicked.connect(self.on_reboot_phone)

        row.addWidget(btn_pdf)
        row.addWidget(btn_md)
        row.addWidget(btn_json)
        row.addWidget(btn_reboot)
        v.addLayout(row)
        layout.addWidget(g)

        rb_box = QGroupBox("Restore Points (Undo Optimizations & Restore Saved Phone Settings)")
        rb_layout = QVBoxLayout(rb_box)
        rb_info = QLabel(
            "Save a snapshot of your current settings, device_config flags, GPU props, standby buckets, "
            "and bloatware state anytime or automatically when prompted before optimizing."
        )
        rb_info.setWordWrap(True)
        rb_layout.addWidget(rb_info)

        rb_row = QHBoxLayout()
        self.restore_points_combo = QComboBox()
        self.restore_points_combo.setMinimumWidth(420)
        btn_save_rp = QPushButton("Save Current Settings Now")
        btn_save_rp.clicked.connect(self.on_save_manual_restore_point)
        btn_restore_rp = QPushButton("1-Click Restore Selected Settings")
        btn_restore_rp.setObjectName("SuccessBtn")
        btn_restore_rp.clicked.connect(self.on_restore_selected_backup)
        rb_row.addWidget(self.restore_points_combo, 1)
        rb_row.addWidget(btn_save_rp)
        rb_row.addWidget(btn_restore_rp)
        rb_layout.addLayout(rb_row)
        layout.addWidget(rb_box)

        layout.addStretch(1)
        self.tabs.addTab(tab, "Restore & Reports")
        self._refresh_restore_points_ui()

    # ------------------------------------------------------------------ Helpers
    def log(self, msg: str) -> None:
        self.log_box.append(msg)

    def _set_busy(self, busy: bool) -> None:
        for btn in (self.btn_scan, self.btn_one_click):
            btn.setEnabled(not busy)

    def _set_all_checks(self, lw: QListWidget, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        for i in range(lw.count()):
            lw.item(i).setCheckState(state)

    def _filter_bloat_lists(self, text: str) -> None:
        q = text.strip().lower()
        for lw in (self.core_bloat_list, self.opt_bloat_list):
            for i in range(lw.count()):
                item = lw.item(i)
                item.setHidden(bool(q) and q not in item.text().lower())

    def _run_bg(self, fn: Callable, on_done: Callable, *args, **kwargs) -> None:
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "Busy", "Another ADB operation is currently running.")
            return
        self._set_busy(True)
        self.worker = WorkerThread(fn, *args, **kwargs)
        self.worker.log_signal.connect(self.log)
        self.worker.error_signal.connect(self._on_worker_error)
        self.worker.finished_signal.connect(lambda res: self._on_worker_success(res, on_done))
        self.worker.start()

    def _on_worker_error(self, err: str) -> None:
        self._set_busy(False)
        self.log(f"[ERROR] {err}")
        QMessageBox.critical(self, "Operation Failed", err)

    def _on_worker_success(self, res: object, cb: Callable) -> None:
        self._set_busy(False)
        cb(res)

    # ------------------------------------------------------------------ Device Scan & UI Population
    def _on_device_selected(self) -> None:
        serial = self.device_combo.currentData()
        if serial and serial != self.current_serial:
            self.current_serial = serial
            self._scan_serial(serial)

    def scan_connected_devices(self, auto_select_filter: str = "Auto") -> None:
        try:
            self.adb = AdbClient()
            ready = self.adb.require_ready_devices()
        except AdbError as exc:
            self.device_subtitle_lbl.setText("No authorized device connected.")
            self.device_combo.clear()
            self.log(f"[ADB CHECK] {exc}")
            msg_text = str(exc)
            if "Samsung" in msg_text and "driver" in msg_text.lower():
                box = QMessageBox(self)
                box.setIcon(QMessageBox.Icon.Warning)
                box.setWindowTitle("Samsung USB Driver Missing")
                box.setText(msg_text)
                btn_wifi = box.addButton("Use Wireless ADB (No Driver)", QMessageBox.ButtonRole.AcceptRole)
                btn_drv = box.addButton("Download Samsung USB Driver", QMessageBox.ButtonRole.ActionRole)
                box.addButton(QMessageBox.StandardButton.Close)
                box.exec()
                clicked = box.clickedButton()
                if clicked == btn_wifi:
                    self.on_wireless_adb()
                elif clicked == btn_drv:
                    QDesktopServices.openUrl(QUrl(SAMSUNG_USB_DRIVER_URL))
            else:
                QMessageBox.warning(self, "ADB Device Not Detected", msg_text)
            return

        self.devices = ready
        prev = self.current_serial
        self.device_combo.clear()
        for d in ready:
            self.device_combo.addItem(d.display_label, d.serial)
        if prev:
            idx = self.device_combo.findData(prev)
            if idx >= 0:
                self.device_combo.setCurrentIndex(idx)
        self.current_serial = self.device_combo.currentData()
        if self.current_serial:
            self._scan_serial(self.current_serial)

    def on_wireless_adb(self) -> None:
        dlg = WirelessAdbDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        conn_addr = dlg.ed_connect.text().strip()
        if not conn_addr:
            QMessageBox.warning(self, "Missing IP:Port", "Please enter the main Wireless debugging IP:Port.")
            return
        try:
            adb = AdbClient()
            out = adb.connect_wireless(
                connect_addr=conn_addr,
                pair_addr=dlg.ed_pair_addr.text(),
                pair_code=dlg.ed_pair_code.text(),
            )
            self.log(f"[WIRELESS ADB]\n{out}")
            self.scan_connected_devices()
        except AdbError as exc:
            QMessageBox.warning(self, "Wireless ADB Error", str(exc))

    def _scan_serial(self, serial: str) -> None:
        self.log(f"Scanning {serial} (hardware, battery, CPU, RAM, network, bloat & security)...")

        def _do_scan() -> DeviceSnapshot:
            assert self.adb
            return scan_device(self.adb, serial, keep_safe_packages=set(), include_security_scan=True)

        self._run_bg(_do_scan, self._apply_snapshot_to_ui)

    def _apply_snapshot_to_ui(self, snap: DeviceSnapshot) -> None:
        if self.before_snapshot is None or self.before_snapshot.serial != snap.serial:
            self.before_snapshot = snap
        self.latest_snapshot = snap

        self.device_subtitle_lbl.setText(
            f"{snap.oem_family} | {snap.market_name} ({snap.model} / {snap.codename}) | "
            f"{snap.ui_version} | Android {snap.android_version}"
        )
        idx = self.oem_combo.findText(snap.oem_family, Qt.MatchFlag.MatchContains)
        if idx >= 0:
            self.oem_combo.setCurrentIndex(idx)

        self.kpi_cards["device"].setText(f"{snap.market_name}\n{snap.ui_version} (SDK {snap.sdk_version})")
        gpu_note = "Mali Guard: SkiaGL" if snap.is_mediatek_mali else f"Renderer: {snap.hwui_renderer}"
        self.kpi_cards["chipset"].setText(f"{snap.chipset_family}\n{gpu_note}")
        self.kpi_cards["ram"].setText(f"{snap.ram_avail_gb} / {snap.ram_total_gb} GB free\nSwap: {snap.swap_total_gb} GB")
        cap = f" | {snap.battery_learned_mah} mAh" if snap.battery_learned_mah else ""
        self.kpi_cards["battery"].setText(f"{snap.battery_level}% ({snap.battery_health_label})\n{snap.battery_temp_c}°C{cap}")
        self.kpi_cards["cpu"].setText(f"{snap.cpu_usage_pct}% CPU | {snap.cpu_temp_c}°C\nLoad: {snap.cpu_load_avg}")
        self.kpi_cards["display"].setText(f"{snap.cur_refresh_rate} / {snap.max_refresh_rate} Hz\nAnim: {snap.animations_scale}x | BlurOff={snap.window_blurs_disabled}")
        self.kpi_cards["storage"].setText(f"{snap.storage_avail} free\nUsed {snap.storage_used} ({snap.storage_pct})")
        self.kpi_cards["network"].setText(f"DNS: {snap.private_dns_display}\n1.1.1.1: {snap.dns_1111_ping_ms} | GW: {snap.gateway_ping_ms}")

        # Speed tab Mali guard
        if snap.is_mediatek_mali:
            self.speed_mali_vk.setChecked(False)
            self.speed_mali_vk.setEnabled(False)
            self.speed_mali_vk.setText("MediaTek Mali GPU -> SkiaGL enforced automatically (prevents TikTok/IG distortion)")
        else:
            self.speed_mali_vk.setEnabled(True)

        self.advisories_list.clear()
        if snap.advisories:
            for adv in snap.advisories:
                self.advisories_list.addItem(f"• {adv}")
        else:
            self.advisories_list.addItem("All primary performance & stability checks look optimal.")

        self.procs_box.setPlainText("\n".join(snap.top_processes) or "N/A")

        # Bloat lists
        self.core_bloat_list.clear()
        for pkg in snap.core_bloat:
            item = QListWidgetItem(pkg)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked)
            self.core_bloat_list.addItem(item)

        self.opt_bloat_list.clear()
        for pkg in snap.optional_bloat:
            item = QListWidgetItem(pkg)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            self.opt_bloat_list.addItem(item)

        self.hogs_info_lbl.setText(
            f"Keep-Notifications Background Clamping targets ({len(snap.background_hogs_keep_notif)}): "
            f"{', '.join(snap.background_hogs_keep_notif) or 'None'}\n\n"
            f"Strict Restrict targets ({len(snap.background_hogs_strict)}): "
            f"{', '.join(snap.background_hogs_strict) or 'None'}"
        )
        self.net_status_lbl.setText(
            f"Wi-Fi Connected: {snap.wifi_connected} | RSSI: {snap.wifi_rssi} | Link Speed: {snap.wifi_link_speed} | "
            f"Freq: {snap.wifi_freq}\nWi-Fi Power Save: {snap.wifi_power_save} | Private DNS: {snap.private_dns_display}\n"
            f"Gateway Ping: {snap.gateway_ping_ms} | 1.1.1.1 Ping: {snap.dns_1111_ping_ms} | DNS Ping: {snap.private_dns_ping_ms}"
        )
        self.compile_status_lbl.setText(
            f"Key core apps not yet in full ARM64 native '-m speed' mode ({len(snap.uncompiled_key_apps)}):\n"
            + ("\n".join(f"• {p}: {st}" for p, st in snap.uncompiled_key_apps.items()) or "All installed key apps are compiled (-m speed)!")
        )

        # Hidden Gems table
        self.gems_table.setRowCount(0)
        for gem in snap.hidden_gems:
            r = self.gems_table.rowCount()
            self.gems_table.insertRow(r)
            chk_item = QTableWidgetItem("")
            chk_item.setFlags(chk_item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            chk_item.setCheckState(Qt.CheckState.Unchecked if gem.already_optimal else Qt.CheckState.Checked)
            self.gems_table.setItem(r, 0, chk_item)
            self.gems_table.setItem(r, 1, QTableWidgetItem(gem.category))
            self.gems_table.setItem(r, 2, QTableWidgetItem(gem.name))
            status_txt = f"{gem.current_value} -> {gem.recommended_value}" + (" [OK]" if gem.already_optimal else "")
            self.gems_table.setItem(r, 3, QTableWidgetItem(status_txt))
            self.gems_table.setItem(r, 4, QTableWidgetItem(gem.description))

        # Security table
        self.sec_table.setRowCount(0)
        for f in snap.security_findings:
            r = self.sec_table.rowCount()
            self.sec_table.insertRow(r)
            self.sec_table.setItem(r, 0, QTableWidgetItem(f.severity))
            self.sec_table.setItem(r, 1, QTableWidgetItem(f.category))
            self.sec_table.setItem(r, 2, QTableWidgetItem(f.target))
            self.sec_table.setItem(r, 3, QTableWidgetItem(f.detail))

        self.log(
            f"Scan complete ({snap.market_name}): {len(snap.core_bloat)} core bloat, "
            f"{len(snap.optional_bloat)} optional, {len(snap.hidden_gems)} hidden gems, "
            f"{len(snap.uncompiled_key_apps)} uncompiled key apps, {len(snap.security_findings)} security entries."
        )

    # ------------------------------------------------------------------ Backup & Restore Helpers
    def _refresh_restore_points_ui(self) -> None:
        self.restore_points_combo.clear()
        for rp in list_restore_points(self.backups_dir):
            self.restore_points_combo.addItem(rp.display_title, rp)

    def _prompt_save_backup(self, action_label: str) -> bool:
        """Ask user Yes/No/Cancel whether to save current settings before any optimization. Return False if canceled."""
        ans = QMessageBox.question(
            self,
            "Save Current Settings Before Optimizing?",
            f"Before running '{action_label}', would you like to save a Restore Point of your current "
            "phone settings, AppOps, runtime flags, and installed bloat packages?\n\n"
            "• Yes = Save Restore Point first (Recommended)\n"
            "• No = Proceed without saving a backup\n"
            "• Cancel = Abort this action",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if ans == QMessageBox.StandardButton.Cancel:
            return False
        if ans == QMessageBox.StandardButton.Yes and self.adb and self.latest_snapshot and self.current_serial:
            s = self.latest_snapshot
            hogs = list(set(s.background_hogs_keep_notif + s.background_hogs_strict))
            bloat = list(set(s.core_bloat + s.optional_bloat))
            capture_restore_point(
                self.adb,
                self.current_serial,
                self.backups_dir,
                s.market_name,
                s.model,
                s.oem_family,
                action_label,
                bloat,
                hogs,
                self.log,
            )
            self._refresh_restore_points_ui()
        return True

    def on_save_manual_restore_point(self) -> None:
        if not self._ensure_ready():
            return
        assert self.adb and self.latest_snapshot and self.current_serial
        s = self.latest_snapshot
        rp = capture_restore_point(
            self.adb,
            self.current_serial,
            self.backups_dir,
            s.market_name,
            s.model,
            s.oem_family,
            "Manual Snapshot",
            list(set(s.core_bloat + s.optional_bloat)),
            list(set(s.background_hogs_keep_notif + s.background_hogs_strict)),
            self.log,
        )
        self._refresh_restore_points_ui()
        QMessageBox.information(self, "Restore Point Saved", f"Saved current settings to:\n{rp.file_path}")

    def on_restore_selected_backup(self) -> None:
        if not self._ensure_ready():
            return
        rp: Optional[RestorePoint] = self.restore_points_combo.currentData()
        if not rp:
            QMessageBox.information(self, "No Backups", "No saved Restore Points found yet.")
            return
        if (
            QMessageBox.question(
                self,
                "Confirm Restore Settings",
                f"Restore settings, props, AppOps, and packages from:\n{rp.display_title}?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return

        def _work():
            assert self.adb and self.current_serial
            restore_from_backup(self.adb, self.current_serial, rp, self.worker.log_signal.emit)
            return scan_device(self.adb, self.current_serial, set(), include_security_scan=True)

        self._run_bg(_work, self._apply_snapshot_to_ui)

    # ------------------------------------------------------------------ Actions
    def _ensure_ready(self) -> bool:
        if not self.adb or not self.latest_snapshot or not self.current_serial:
            QMessageBox.warning(self, "No Device", "Click 'Re-Scan Phone' first after connecting your phone via ADB.")
            return False
        return True

    def on_one_click_optimize(self) -> None:
        if not self._ensure_ready():
            return
        assert self.latest_snapshot and self.adb and self.current_serial
        dlg = KeepSafeDialog(self.latest_snapshot, self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        if not self._prompt_save_backup("1-Click Full Optimize"):
            return
        cfg = dlg.build_config()
        before = self.before_snapshot or self.latest_snapshot

        def _work():
            assert self.adb and self.latest_snapshot
            return run_full_one_click_optimize(self.adb, self.latest_snapshot, cfg, self.worker.log_signal.emit)

        def _done(payload) -> None:
            res, after_snap = payload
            self.last_result = res
            self._apply_snapshot_to_ui(after_snap)

            inst_text = "\n".join(f"{i}. {s}" for i, s in enumerate(res.instructions, 1))
            summary = (
                f"Optimization finished on {after_snap.market_name}!\n\n"
                f"• Uninstalled: {len(res.uninstalled_packages)} | Disabled: {len(res.disabled_packages)}\n"
                f"• Compiled ARM64 (-m speed): {len(res.compiled_packages)} core apps\n"
                f"• Clamped background hogs: {len(res.clamped_keep_notif) + len(res.clamped_strict)}\n\n"
                f"REQUIRED NEXT STEPS:\n{inst_text}\n\n"
                "Would you like to generate a Before & After PDF Comparison Report now?"
            )
            ans = QMessageBox.question(
                self,
                "1-Click Optimization Complete — Generate PDF Report?",
                summary,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self.on_export_report("pdf", override_before=before)

            if res.needs_reboot:
                reb = QMessageBox.question(
                    self,
                    "Reboot Phone Now?",
                    "Do you want to reboot your phone now so ART UFFD GC, IORap, and Memory Extension changes take full effect?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if reb == QMessageBox.StandardButton.Yes and self.adb and self.current_serial:
                    self.adb.reboot(self.current_serial)
                    self.log("Reboot command sent to device.")

        self._run_bg(_work, _done)

    def on_debloat_selected(self) -> None:
        if not self._ensure_ready():
            return
        assert self.adb and self.current_serial and self.latest_snapshot
        pkgs: List[str] = []
        for lw in (self.core_bloat_list, self.opt_bloat_list):
            for i in range(lw.count()):
                it = lw.item(i)
                if it.checkState() == Qt.CheckState.Checked:
                    pkgs.append(it.text())
        if not pkgs:
            QMessageBox.information(self, "Nothing Checked", "Check at least one package to remove.")
            return
        if (
            QMessageBox.question(
                self,
                "Confirm Removal",
                f"Uninstall/disable {len(pkgs)} selected package(s) for user 0?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        if not self._prompt_save_backup(f"Debloat {len(pkgs)} Package(s)"):
            return

        def _work():
            assert self.adb and self.current_serial
            u, d, s = debloat_packages(self.adb, self.current_serial, pkgs, set(), self.worker.log_signal.emit)
            snap = scan_device(self.adb, self.current_serial, set(), include_security_scan=True)
            return (u, d, s, snap)

        self._run_bg(_work, lambda res: self._apply_snapshot_to_ui(res[3]))

    def on_restore_package(self) -> None:
        if not self._ensure_ready():
            return
        pkg = self.restore_input.text().strip()
        if not pkg:
            return
        assert self.adb and self.current_serial
        out = restore_package(self.adb, self.current_serial, pkg, self.log)
        QMessageBox.information(self, "Restore Result", out or "Done")
        self.scan_connected_devices()

    def on_apply_speed_only(self) -> None:
        if not self._ensure_ready():
            return
        if not self._prompt_save_backup("Speed, GPU & ART Boost"):
            return
        lock_hz = self.speed_lock_hz.isChecked()
        allow_vk = self.speed_mali_vk.isChecked()

        def _work():
            assert self.adb and self.latest_snapshot and self.current_serial
            apply_speed_optimization(self.adb, self.latest_snapshot, lock_hz, allow_vk, self.worker.log_signal.emit)
            return scan_device(self.adb, self.current_serial, set(), include_security_scan=False)

        self._run_bg(_work, self._apply_snapshot_to_ui)

    def on_apply_hidden_gems(self) -> None:
        if not self._ensure_ready():
            return
        assert self.latest_snapshot
        selected: List[HiddenGem] = []
        for r in range(self.gems_table.rowCount()):
            chk = self.gems_table.item(r, 0)
            if chk and chk.checkState() == Qt.CheckState.Checked and r < len(self.latest_snapshot.hidden_gems):
                selected.append(self.latest_snapshot.hidden_gems[r])
        if not selected:
            QMessageBox.information(self, "No Gems Selected", "Check at least one Hidden Gem to apply.")
            return
        if not self._prompt_save_backup(f"Apply {len(selected)} Hidden Gems"):
            return

        def _work():
            assert self.adb and self.current_serial
            apply_selected_hidden_gems(self.adb, self.current_serial, selected, self.worker.log_signal.emit)
            return scan_device(self.adb, self.current_serial, set(), include_security_scan=False)

        self._run_bg(_work, self._apply_snapshot_to_ui)

    def on_apply_post_reboot(self) -> None:
        if not self._ensure_ready():
            return
        assert self.adb and self.latest_snapshot
        apply_post_reboot_boost(self.adb, self.latest_snapshot, self.speed_mali_vk.isChecked(), self.log)
        QMessageBox.information(self, "Post-Reboot Boost", "Runtime renderer & SurfaceFlinger tweaks applied.")

    def on_export_bat(self) -> None:
        if not self._ensure_ready():
            return
        assert self.latest_snapshot
        path = export_post_reboot_bat(self.scripts_dir, self.latest_snapshot, self.speed_mali_vk.isChecked())
        self.log(f"Exported post-reboot script: {path}")
        QMessageBox.information(self, "Script Saved", f"Saved clickable post-reboot script:\n{path}")

    def on_clamp_hogs(self) -> None:
        if not self._ensure_ready():
            return
        if not self._prompt_save_backup("Background Hog Clamping"):
            return

        def _work():
            assert self.adb and self.latest_snapshot and self.current_serial
            return apply_background_clamping(
                self.adb,
                self.current_serial,
                self.latest_snapshot.background_hogs_keep_notif,
                self.latest_snapshot.background_hogs_strict,
                self.worker.log_signal.emit,
            )

        self._run_bg(_work, lambda _: QMessageBox.information(self, "Done", "Background hog clamping applied."))

    def on_apply_network(self) -> None:
        if not self._ensure_ready():
            return
        if not self._prompt_save_backup("Wi-Fi, 5G & Private DNS Boost"):
            return
        dns = self.net_dns_combo.currentData()

        def _work():
            assert self.adb and self.latest_snapshot and self.current_serial
            apply_network_optimization(self.adb, self.latest_snapshot, dns, self.worker.log_signal.emit)
            return scan_device(self.adb, self.current_serial, set(), include_security_scan=False)

        self._run_bg(_work, self._apply_snapshot_to_ui)

    def on_compile_trim(self) -> None:
        if not self._ensure_ready():
            return
        bg_dex = self.compile_bg_dexopt.isChecked()

        def _work():
            assert self.adb and self.latest_snapshot and self.current_serial
            compile_arm64_and_trim(self.adb, self.latest_snapshot, bg_dex, self.worker.log_signal.emit)
            return scan_device(self.adb, self.current_serial, set(), include_security_scan=False)

        self._run_bg(_work, self._apply_snapshot_to_ui)

    def on_remove_security_target(self) -> None:
        if not self._ensure_ready():
            return
        row = self.sec_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Row", "Select a package row in the Security table first.")
            return
        target = self.sec_table.item(row, 2).text().strip()
        if "." not in target or " " in target:
            QMessageBox.information(self, "Not a Package", f"'{target}' is not an uninstallable package.")
            return
        if (
            QMessageBox.question(
                self,
                "Confirm Removal",
                f"Uninstall/disable flagged package '{target}'?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return

        def _work():
            assert self.adb and self.current_serial
            debloat_packages(self.adb, self.current_serial, [target], set(), self.worker.log_signal.emit)
            return scan_device(self.adb, self.current_serial, set(), include_security_scan=True)

        self._run_bg(_work, self._apply_snapshot_to_ui)

    def on_export_report(self, fmt: str, override_before: Optional[DeviceSnapshot] = None) -> None:
        if not self._ensure_ready():
            return
        before = override_before or self.before_snapshot or self.latest_snapshot
        after = self.latest_snapshot
        assert before and after
        if fmt == "pdf":
            out_path = export_pdf_report(self.reports_dir, before, after, self.last_result)
        elif fmt == "md":
            out_path = export_markdown_report(self.reports_dir, before, after, self.last_result)
        else:
            out_path = export_json_report(self.reports_dir, before, after, self.last_result)
        self.log(f"Generated {fmt.upper()} report: {out_path}")
        QMessageBox.information(self, "Report Generated", f"Saved report to:\n{out_path}")

    def on_reboot_phone(self) -> None:
        if not self._ensure_ready():
            return
        if (
            QMessageBox.question(
                self,
                "Confirm Reboot",
                f"Reboot {self.latest_snapshot.market_name} ({self.current_serial}) now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            == QMessageBox.StandardButton.Yes
        ):
            assert self.adb and self.current_serial
            self.adb.reboot(self.current_serial)
            self.log("Reboot command sent.")


def launch_gui() -> int:
    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()
    return app.exec()
