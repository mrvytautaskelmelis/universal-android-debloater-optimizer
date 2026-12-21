"""Cross-platform ADB executable discovery, device detection, and safe shell execution."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
from typing import List, Optional


class AdbError(RuntimeError):
    """Raised when ADB is missing, unauthorized, or no device is attached."""


SAMSUNG_USB_DRIVER_URL = "https://developer.samsung.com/android-usb-driver"


def detect_windows_missing_usb_driver() -> Optional[str]:
    """Return OEM hint if Windows sees a plugged-in Samsung/Android phone missing its ADB driver."""
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["pnputil", "/enum-devices", "/problem"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            **_no_window_kwargs(),
        )
        txt = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except Exception:
        return None

    low = txt.lower()
    if "vid_04e8" in low or "samsung_android" in low or "samsung mobile" in low:
        return "Samsung"
    if "adb interface" in low or "android composite" in low:
        return "Android"
    return None


@dataclass
class AdbDeviceInfo:
    """Represents one device line returned by `adb devices -l`."""

    serial: str
    state: str
    model: str = ""
    product: str = ""
    device: str = ""
    transport_id: str = ""

    @property
    def is_ready(self) -> bool:
        return self.state == "device"

    @property
    def display_label(self) -> str:
        name = self.model.replace("_", " ") if self.model else self.device or "Android Device"
        return f"{name} ({self.serial}) [{self.state}]"


def _no_window_kwargs() -> dict:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def find_adb_executable(custom_path: Optional[str] = None) -> str:
    """Locate adb binary across PATH, Android SDK defaults, or local folder."""
    candidates: List[Path] = []
    if custom_path:
        candidates.append(Path(custom_path))

    env_adb = shutil.which("adb")
    if env_adb:
        candidates.append(Path(env_adb))

    here = Path(__file__).resolve().parent.parent
    exe_name = "adb.exe" if os.name == "nt" else "adb"
    candidates.append(here / exe_name)
    candidates.append(here / "platform-tools" / exe_name)

    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / "Android" / "Sdk" / "platform-tools" / "adb.exe")

    android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if android_home:
        candidates.append(Path(android_home) / "platform-tools" / exe_name)

    home = Path.home()
    candidates.extend(
        [
            home / "Android" / "Sdk" / "platform-tools" / exe_name,
            home / "Library" / "Android" / "sdk" / "platform-tools" / exe_name,
            Path("/usr/bin/adb"),
            Path("/opt/homebrew/bin/adb"),
        ]
    )

    for cand in candidates:
        if cand and cand.is_file():
            return str(cand)

    raise AdbError(
        "ADB executable not found.\n"
        "Install Android SDK Platform Tools or place adb in your system PATH "
        "(e.g. %LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe)."
    )


class AdbClient:
    """Thin, safe wrapper around ADB CLI commands."""

    def __init__(self, adb_path: Optional[str] = None):
        self.adb_path = find_adb_executable(adb_path)

    def run_raw(
        self,
        args: List[str],
        serial: Optional[str] = None,
        stdin_text: Optional[str] = None,
        timeout: int = 30,
    ) -> subprocess.CompletedProcess:
        cmd = [self.adb_path]
        if serial:
            cmd.extend(["-s", serial])
        cmd.extend(args)

        return subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            **_no_window_kwargs(),
        )

    def list_devices(self) -> List[AdbDeviceInfo]:
        self.run_raw(["start-server"], timeout=15)
        proc = self.run_raw(["devices", "-l"], timeout=15)
        devices: List[AdbDeviceInfo] = []
        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("List of devices") or line.startswith("*"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            if serial.startswith("emulator-"):
                continue
            kv = {}
            for token in parts[2:]:
                if ":" in token:
                    k, v = token.split(":", 1)
                    kv[k] = v
            devices.append(
                AdbDeviceInfo(
                    serial=serial,
                    state=state,
                    model=kv.get("model", ""),
                    product=kv.get("product", ""),
                    device=kv.get("device", ""),
                    transport_id=kv.get("transport_id", ""),
                )
            )
        return devices

    def require_ready_devices(self) -> List[AdbDeviceInfo]:
        all_devs = self.list_devices()
        ready = [d for d in all_devs if d.is_ready]
        if ready:
            return ready

        unauth = [d for d in all_devs if d.state == "unauthorized"]
        if unauth:
            raise AdbError(
                f"Device {unauth[0].serial} is connected but UNAUTHORIZED.\n\n"
                "Unlock your phone screen, tap 'Always allow from this computer' on the "
                "'Allow USB debugging?' popup, then press Re-Scan."
            )

        offline = [d for d in all_devs if d.state == "offline"]
        if offline:
            raise AdbError(
                f"Device {offline[0].serial} is OFFLINE.\n\n"
                "Unplug and reconnect the USB cable, switch USB mode to File Transfer (MTP), "
                "and toggle USB Debugging OFF/ON."
            )

        missing_drv = detect_windows_missing_usb_driver()
        if missing_drv == "Samsung":
            raise AdbError(
                "Your Samsung Galaxy is plugged into USB, but Windows is missing the Samsung USB ADB driver!\n\n"
                "Choose either quick fix:\n"
                "1. Fastest (No Driver Needed): Click 'Wireless ADB' at the top -> on your Samsung go to "
                "Settings -> Developer options -> Wireless debugging -> Pair device with pairing code.\n"
                f"2. For USB Cable: Install the official Samsung Android USB Driver ({SAMSUNG_USB_DRIVER_URL}), "
                "replug your cable, unlock the phone, tap Allow, then click Re-Scan Phone."
            )
        if missing_drv == "Android":
            raise AdbError(
                "An Android phone is plugged into USB, but Windows failed to load its ADB driver.\n\n"
                "Use the 'Wireless ADB' button (no USB driver required) via Developer options -> Wireless debugging, "
                "or install your phone brand's official Windows USB driver and replug."
            )

        raise AdbError(
            "No physical Android device detected over ADB.\n\n"
            "Setup checklist:\n"
            "• Xiaomi / Redmi / POCO: Settings -> About phone -> tap OS/MIUI version 7x -> "
            "Additional settings -> Developer options -> enable USB debugging & USB debugging (Security settings).\n"
            "• Samsung Galaxy: Settings -> About phone -> Software information -> tap Build number 7x -> "
            "Developer options -> enable USB debugging (or use Wireless debugging if Windows lacks Samsung USB drivers).\n"
            "• Huawei / Honor: Settings -> About phone -> tap Build number 7x -> System & updates -> "
            "Developer options -> enable USB debugging & Allow ADB debugging in charge-only mode."
        )

    def connect_wireless(
        self,
        connect_addr: str,
        pair_addr: str = "",
        pair_code: str = "",
    ) -> str:
        """Pair (optional) and connect to an Android device over Wireless ADB."""
        logs: List[str] = []
        self.run_raw(["start-server"], timeout=15)
        if pair_addr.strip() and pair_code.strip():
            pair_proc = self.run_raw(["pair", pair_addr.strip(), pair_code.strip()], timeout=20)
            pair_out = ((pair_proc.stdout or "") + " " + (pair_proc.stderr or "")).strip()
            logs.append(f"Pair: {pair_out}")
            if pair_proc.returncode != 0 or "failed" in pair_out.lower():
                raise AdbError(f"Wireless pairing failed:\n{pair_out}")

        conn_proc = self.run_raw(["connect", connect_addr.strip()], timeout=20)
        conn_out = ((conn_proc.stdout or "") + " " + (conn_proc.stderr or "")).strip()
        logs.append(f"Connect: {conn_out}")
        if conn_proc.returncode != 0 or "failed" in conn_out.lower() or "unable" in conn_out.lower():
            raise AdbError(f"Wireless connect failed:\n{conn_out}")
        return "\n".join(logs)

    def shell(self, serial: str, command: str, timeout: int = 30) -> str:
        proc = self.run_raw(["shell", command], serial=serial, timeout=timeout)
        return (proc.stdout or "") + (proc.stderr or "")

    def shell_script(self, serial: str, script: str, timeout: int = 120) -> str:
        lf_script = script.replace("\r\n", "\n")
        if not lf_script.endswith("\n"):
            lf_script += "\n"
        proc = self.run_raw(["shell", "sh"], serial=serial, stdin_text=lf_script, timeout=timeout)
        return (proc.stdout or "") + (proc.stderr or "")

    def reboot(self, serial: str) -> str:
        proc = self.run_raw(["reboot"], serial=serial, timeout=15)
        if proc.returncode != 0:
            raise AdbError(proc.stderr.strip() or "Failed to send reboot command.")
        return "Reboot command sent."
