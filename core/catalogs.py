"""OEM, SoC, Essential-Protection, Background-Hog, and Threat catalogs."""

from __future__ import annotations

from typing import Dict, List, Set

# Essential packages that MUST NEVER be automatically uninstalled/disabled.
# Includes core OS UI, telephony, Play Services, launchers, default keep-safe chat/bank apps,
# and known user-facing apps whose names resemble OEM stubs (e.g. com.facebook.aura = Meta Muse).
ESSENTIAL_SAFETY_BLACKLIST: Set[str] = {
    # Android / Play Core
    "android",
    "com.android.systemui",
    "com.android.settings",
    "com.android.phone",
    "com.android.server.telecom",
    "com.android.providers.telephony",
    "com.android.providers.contacts",
    "com.android.contacts",
    "com.android.dialer",
    "com.android.mms",
    "com.android.vending",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.google.android.webview",
    "com.google.android.packageinstaller",
    "com.google.android.apps.messaging",
    "com.google.android.dialer",
    "com.google.android.contacts",
    "com.google.android.inputmethod.latin",
    "com.android.chrome",
    "com.android.camera",
    "com.google.android.apps.bard",
    # Xiaomi / HyperOS / MIUI Essentials
    "com.miui.securitycenter",
    "com.miui.powerkeeper",
    "com.xiaomi.finddevice",
    "com.xiaomi.account",
    "com.lbe.security.miui",
    "com.miui.home",
    "com.mi.android.globallauncher",
    "com.android.updater",
    "com.xiaomi.xmsf",
    "com.xiaomi.xmsfkeeper",
    "com.miui.gallery",
    "com.miui.mediaviewer",
    "com.xiaomi.wearable",
    "com.mi.health",
    "com.mi.healthglobal",
    "com.miui.global.packageinstaller",
    # Samsung One UI Essentials
    "com.sec.android.app.launcher",
    "com.samsung.android.incallui",
    "com.samsung.android.dialer",
    "com.samsung.android.messaging",
    "com.samsung.android.contacts",
    "com.samsung.android.lool",
    "com.samsung.android.knox.containercore",
    "com.samsung.android.kgclient",
    "com.samsung.android.biometrics.app.setting",
    "com.samsung.android.authfw",
    "com.samsung.android.honeyboard",
    "com.sec.android.app.setupwizard",
    "com.wssyncmldm",
    "com.sec.android.soagent",
    "com.samsung.android.mcfserver",
    "com.samsung.android.mcfds",
    "com.samsung.wearable.watch7plugin",
    "com.samsung.accessory.pearlmgr",
    "com.samsung.android.scs",
    "com.sec.android.app.camera",
    "com.sec.android.gallery3d",
    # Huawei / Honor EMUI & MagicOS Essentials
    "com.huawei.android.launcher",
    "com.hihonor.android.launcher",
    "com.huawei.systemmanager",
    "com.hihonor.systemmanager",
    "com.huawei.hwid",
    "com.hihonor.id",
    "com.huawei.appmarket",
    "com.huawei.camera",
    "com.huawei.photos",
    "com.android.gallery3d",
    "com.huawei.android.hwouc",
    "com.huawei.powergenie",
    "com.huawei.securityserver",
    "com.huawei.trustspace",
    "com.huawei.android.internal.app",
    "com.huawei.contacts",
    "com.huawei.mms",
    "com.huawei.health",
    # Daily Comms, Banking, Music & User AI Apps (Never auto-removed)
    "com.facebook.orca",
    "com.facebook.katana",
    "com.facebook.aura",  # Meta Muse AI assistant — NOT carrier OOBE bloat
    "com.instagram.android",
    "com.snapchat.android",
    "com.zhiliaoapp.musically",
    "com.whatsapp",
    "org.telegram.messenger",
    "com.discord",
    "com.google.android.apps.walletnfcrel",
    "com.samsung.android.spay",
    "com.spotify.music",
    "com.google.android.youtube",
    "com.google.android.apps.youtube.music",
}

# Human-friendly labels for user Keep-Safe selection and reporting
KEEP_SAFE_APP_GROUPS: Dict[str, List[str]] = {
    "Photos, Gallery & Camera": [
        "com.android.camera",
        "com.miui.gallery",
        "com.miui.mediaviewer",
        "com.sec.android.app.camera",
        "com.sec.android.gallery3d",
        "com.huawei.camera",
        "com.huawei.photos",
        "com.google.android.apps.photos",
    ],
    "Messenger, Snapchat & Chats": [
        "com.facebook.orca",
        "com.snapchat.android",
        "com.whatsapp",
        "org.telegram.messenger",
        "com.discord",
        "com.google.android.apps.messaging",
        "com.samsung.android.messaging",
    ],
    "Instagram, Facebook & TikTok": [
        "com.instagram.android",
        "com.facebook.katana",
        "com.zhiliaoapp.musically",
    ],
    "Banking & Mobile Wallets": [
        "com.google.android.apps.walletnfcrel",
        "com.samsung.android.spay",
        "com.paypal.android.p2pmobile",
        "com.revolut.revolut",
    ],
    "AI Assistants (Gemini & Meta Muse)": [
        "com.google.android.apps.bard",
        "com.facebook.aura",
    ],
    "Wearables & Watch Apps": [
        "com.xiaomi.wearable",
        "com.mi.healthglobal",
        "com.samsung.android.app.watchmanager",
        "com.huawei.health",
    ],
    "Music & Media Players": [
        "com.spotify.music",
        "com.google.android.apps.youtube.music",
        "com.google.android.youtube",
        "com.miui.player",
        "org.videolan.vlc",
    ],
    "Browsers & Cloud (Chrome, OneDrive, Xiaomi Cloud)": [
        "com.android.chrome",
        "com.microsoft.skydrive",
        "com.miui.cloudservice",
        "com.miui.cloudbackup",
        "com.samsung.android.scloud",
        "com.huawei.hidisk",
    ],
}

XIAOMI_CORE_BLOAT: List[str] = [
    # Ads, Analytics, Telemetry & System Loggers
    "com.miui.msa.global",
    "com.miui.systemAdSolution",
    "com.miui.analytics",
    "com.miui.daemon",
    "com.xiaomi.joyose",
    "com.xiaomi.discover",
    "com.miui.bugreport",
    "com.miui.miservice",
    "com.miui.misightservice",
    "com.miui.yellowpage",
    "com.xiaomi.ugd",
    "com.miui.audiomonitor",
    "com.miui.hybrid",
    "com.miui.hybrid.accessory",
    "com.bsp.catchlog",
    "com.debug.loggerui",
    "com.xiaomi.mtb",
    # Xiaomi Ad-heavy Preinstalls
    "com.miui.android.fashiongallery",
    "com.mi.globalminusscreen",
    "com.miui.personalassistant",
    "com.mi.globalbrowser",
    "com.android.browser",
    "com.miui.videoplayer",
    "com.xiaomi.glgm",
    "com.xiaomi.gamecenter",
    "com.mi.global.bbs",
    "com.mi.global.shop",
    "com.xiaomi.mipicks",
    "com.xiaomi.market",
    "com.xiaomi.payment",
    "com.mipay.wallet.in",
    "com.miui.cleaner",
    "com.mi.appfinder",
    "com.miui.huanji",
    "com.miui.phrase",
    "com.miui.touchassistant",
    "com.xiaomi.barrage",
    "com.miui.newmidrive",
    # Partner / Carrier / Meta Stubs
    "com.facebook.appmanager",
    "com.facebook.services",
    "com.facebook.system",
    "cn.wps.xiaomi.abroad.lite",
    "com.orange.update",
    "de.telekom.tsc",
    "com.wdstechnology.android.kryten",
    "android.autoinstalls.config.Xiaomi.model",
    "com.amazon.appmanager",
    "com.netflix.partner.activation",
]

SAMSUNG_CORE_BLOAT: List[str] = [
    # Samsung Customization Service, Telemetry, Ads & AppCloud
    "com.samsung.android.rubin.app",
    "com.samsung.android.dbsc",
    "com.sec.spp.push",
    "com.samsung.android.knox.analytics.uploader",
    "com.samsung.android.dsms",
    "com.samsung.slsi.telephony.silentlogging",
    "com.sec.imslogger",
    "com.samsung.android.app.omcagent",
    "com.samsung.android.sdm.config",
    "com.samsung.android.app.updatecenter",
    "com.aura.oobe.samsung",
    "com.aura.oobe.samsung.gl",
    "com.dti.samsung",
    "com.ironsource.appcloud.oobe",
    "com.samsung.android.mapsagent",
    "com.samsung.android.dqagent",
    "com.sec.android.diagmonagent",
    "com.samsung.android.beaconmanager",
    "com.samsung.android.app.spage",
    "com.samsung.android.app.tips",
    "com.samsung.android.kidsinstaller",
    "com.sec.android.app.kidshome",
    "com.samsung.android.app.watchmanagerstub",
    "com.samsung.android.svcagent",
    "com.samsung.android.ipsgeofence",
    "com.samsung.android.dynamiclock",
    "com.samsung.storyservice",
    "com.samsung.android.smartsuggestions",
    "com.samsung.android.mocca",
    "com.sec.android.app.dexonpc",
    "com.sec.android.app.chromecustomizations",
    # Bixby & AR Stickers
    "com.samsung.android.bixby.agent",
    "com.samsung.android.bixby.wakeup",
    "com.samsung.android.bixbyvision.framework",
    "com.samsung.android.bixby.ondevice.dede",
    "com.samsung.android.bixby.ondevice.enus",
    "com.samsung.android.bixby.ondevice.ruxx",
    "com.samsung.android.visionintelligence",
    "com.samsung.android.ardrawing",
    "com.samsung.android.aremoji",
    "com.samsung.android.aremojieditor",
    "com.samsung.android.arzone",
    "com.samsung.android.app.camera.sticker.facearavatar.preload",
    "com.sec.android.mimage.avatarstickers",
    "com.samsung.android.stickercenter",
    "com.samsung.android.autodoodle.service",
    "com.samsung.android.livestickers",
    # Foreign Samsung TTS Packs (keeps en_gb / en_us)
    "com.samsung.SMT.lang_de_de_f00",
    "com.samsung.SMT.lang_de_de_g01",
    "com.samsung.SMT.lang_de_de_l01",
    "com.samsung.SMT.lang_es_es_f00",
    "com.samsung.SMT.lang_es_mx_f00",
    "com.samsung.SMT.lang_es_us_f00",
    "com.samsung.SMT.lang_fr_fr_f00",
    "com.samsung.SMT.lang_hi_in_f00",
    "com.samsung.SMT.lang_it_it_f00",
    "com.samsung.SMT.lang_pl_pl_f00",
    "com.samsung.SMT.lang_pt_br_f00",
    "com.samsung.SMT.lang_ru_ru_f00",
    "com.samsung.SMT.lang_ru_ru_m00",
    "com.samsung.SMT.lang_th_th_f00",
    "com.samsung.SMT.lang_vi_vn_f00",
    # Gaming Hub / Game Optimizing Service
    "com.samsung.android.game.gamehome",
    "com.samsung.android.game.gametools",
    "com.samsung.android.game.gos",
    # Meta & Partner Bloat Stubs
    "com.facebook.appmanager",
    "com.facebook.services",
    "com.facebook.system",
    "com.netflix.partner.activation",
    "com.amazon.appmanager",
]

HUAWEI_CORE_BLOAT: List[str] = [
    # Huawei / Honor Analytics, Ad ID, Loggers & Push Ads
    "com.huawei.hianalytics",
    "com.huawei.bd",
    "com.huawei.hiview",
    "com.huawei.hiviewtunnel",
    "com.huawei.hitouch",
    "com.huawei.recsys",
    "com.huawei.iaware",
    "com.huawei.intelligent",
    "com.huawei.search",
    "com.huawei.hiassistant",
    "com.huawei.vassistant",
    "com.huawei.fastapp",
    "com.huawei.gameassistant",
    "com.huawei.gamebox",
    "com.huawei.hifolder",
    "com.huawei.magazine",
    "com.huawei.android.tips",
    "com.huawei.tips",
    "com.huawei.mycenter",
    "com.huawei.phoneservice",
    "com.huawei.appmarket.overlay",
    "com.huawei.browser",
    "com.huawei.himovie.overseas",
    "com.huawei.hwvplayer.youku",
    "com.huawei.hicloud",
    "com.huawei.wallet",
    "com.huawei.parentcontrol",
    "com.huawei.skytone",
    "com.huawei.android.karaoke",
    "com.huawei.HwMultiScreenShot",
    "com.hihonor.search",
    "com.hihonor.intelligent",
    "com.hihonor.awareness",
    "com.hihonor.tips",
    "com.hihonor.gameassistant",
    "com.hihonor.hiboard",
    # Partner Bloat
    "com.facebook.appmanager",
    "com.facebook.services",
    "com.facebook.system",
    "com.booking",
    "com.amazon.appmanager",
]

COMMON_GOOGLE_AOSP_BLOAT: List[str] = [
    "com.google.android.adservices.api",
    "com.google.mainline.adservices",
    "com.google.mainline.telemetry",
    "com.google.android.ondevicepersonalization.services",
    "com.google.android.federatedcompute",
    "com.google.android.feedback",
    "com.google.android.partnersetup",
    "com.google.android.apps.wellbeing",
    "com.google.android.apps.podcasts",
    "com.google.android.apps.magazines",
    "com.android.bookmarkprovider",
    "com.android.providers.partnerbookmarks",
    "com.android.egg",
    "com.android.dreams.basic",
    "com.android.traceur",
    "com.android.printservice.recommendation",
]

CHIPSET_BLOAT: Dict[str, List[str]] = {
    "MediaTek": [
        "com.mediatek.atci.service",
        "com.mediatek.atmwifimeta",
        "com.mediatek.mdmconfig",
        "com.mediatek.mdmlsample",
        "com.mediatek.ygps",
        "com.mediatek.duraspeed",
    ],
    "Snapdragon": [
        "com.qualcomm.qti.optinoverlay",
        "com.qualcomm.qti.qms.service.telemetry",
        "com.qti.qualcomm.datastatusnotification",
        "com.qualcomm.qti.perfdump",
        "com.qualcomm.qti.qdma",
    ],
    "Exynos": [],
    "Kirin": [],
    "Other": [],
}

OPTIONAL_UTILITIES_BY_OEM: Dict[str, List[str]] = {
    "Xiaomi": [
        "com.microsoft.appmanager",
        "com.microsoft.deviceintegrationservice",
        "com.microsoftsdk.crossdeviceservicebroker",
        "com.miui.cloudservice",
        "com.miui.cloudbackup",
        "com.miui.micloudsync",
        "com.xiaomi.micloud.sdk",
        "com.miui.player",
        "com.miui.compass",
        "com.xiaomi.midrop",
        "com.xiaomi.scanner",
        "com.android.thememanager",
        "com.google.android.marvin.talkback",
        "com.google.android.apps.photos",
        "com.google.android.videos",
        "com.google.android.apps.tachyon",
        "com.google.android.apps.subscriptions.red",
    ],
    "Samsung": [
        "com.microsoft.appmanager",
        "com.microsoft.deviceintegrationservice",
        "com.microsoft.skydrive",
        "com.samsung.android.mdx",
        "com.samsung.android.scloud",
        "com.samsung.android.fmm",
        "com.samsung.android.themestore",
        "com.sec.android.app.samsungapps",
        "com.samsung.android.da.daagent",
        "com.samsung.android.app.routines",
        "com.samsung.android.smartmirroring",
        "com.samsung.android.allshare.service.mediashare",
        "com.sec.android.app.sbrowser",
        "com.samsung.android.calendar",
        "com.samsung.android.app.notes",
        "com.google.android.marvin.talkback",
        "com.google.android.apps.photos",
        "com.google.android.videos",
        "com.google.android.apps.tachyon",
        "com.google.android.apps.subscriptions.red",
    ],
    "Huawei": [
        "com.huawei.hidisk",
        "com.huawei.android.thememanager",
        "com.huawei.compass",
        "com.huawei.scanner",
        "com.huawei.hishare",
        "com.huawei.pcassistant",
        "com.huawei.mirrorlink",
        "com.huawei.music",
        "com.google.android.marvin.talkback",
        "com.google.android.apps.tachyon",
    ],
    "Android": [
        "com.microsoft.appmanager",
        "com.google.android.marvin.talkback",
        "com.google.android.apps.photos",
        "com.google.android.videos",
        "com.google.android.apps.tachyon",
        "com.google.android.apps.subscriptions.red",
    ],
}

# Known adware / OOBE dropper / PUAs & suspicious signatures for the Security Scanner
KNOWN_ADWARE_PACKAGES: Dict[str, str] = {
    "com.aura.oobe.samsung": "IronSource/Aura OOBE app-installer bloatware",
    "com.aura.oobe.samsung.gl": "IronSource/Aura OOBE app-installer bloatware",
    "com.aura.oobe.vodafone": "Carrier OOBE app dropper",
    "com.orange.aura.oobe": "Carrier OOBE app dropper",
    "com.ironsource.appcloud.oobe": "IronSource AppCloud ad dropper",
    "com.ironsource.appcloud.oobe.hutchison": "IronSource AppCloud ad dropper",
    "com.dti.samsung": "Digital Turbine silent app installer",
    "com.dti.telefonica": "Digital Turbine silent app installer",
    "com.dti.bouyguestelecom": "Digital Turbine silent app installer",
    "com.miui.msa.global": "MIUI System Ads (MSA) ad injector",
    "com.miui.systemAdSolution": "MIUI System Ad Solution",
    "com.samsung.android.rubin.app": "Samsung Customization Service ad/behavior profiling",
    "com.samsung.android.dbsc": "Samsung Consent/Personalized Ads service",
}

BACKGROUND_HOG_KEEP_NOTIFS: List[str] = [
    "com.facebook.katana",
    "com.instagram.android",
    "com.zhiliaoapp.musically",
    "com.facebook.orca",
]

BACKGROUND_HOG_STRICT: List[str] = [
    "com.instagram.barcelona",
    "com.einnovation.temu",
    "com.alibaba.aliexpresshd",
    "com.alibaba.intl.android.apps.poseidon",
    "com.zzkko",
    "com.microsoft.bing",
    "com.ebay.mobile",
    "com.booking",
    "com.airbnb.android",
]

KEY_COMPILE_CANDIDATES: List[str] = [
    "com.miui.home",
    "com.mi.android.globallauncher",
    "com.sec.android.app.launcher",
    "com.huawei.android.launcher",
    "com.hihonor.android.launcher",
    "com.android.systemui",
    "com.android.settings",
    "com.android.camera",
    "com.miui.gallery",
    "com.sec.android.app.camera",
    "com.sec.android.gallery3d",
    "com.huawei.camera",
    "com.huawei.photos",
    "com.google.android.inputmethod.latin",
    "com.samsung.android.honeyboard",
    "com.android.chrome",
    "com.sec.android.app.sbrowser",
    "com.google.android.googlequicksearchbox",
    "com.facebook.orca",
    "com.snapchat.android",
    "com.whatsapp",
    "org.telegram.messenger",
    "com.instagram.android",
    "com.facebook.katana",
    "com.facebook.aura",
    "com.zhiliaoapp.musically",
    "com.google.android.youtube",
    "com.google.android.apps.youtube.music",
    "com.spotify.music",
    "com.google.android.apps.bard",
    "com.microsoft.teams",
]


def detect_oem_family(manufacturer: str, brand: str, ui_hint: str) -> str:
    combined = f"{manufacturer} {brand} {ui_hint}".lower()
    if any(k in combined for k in ("xiaomi", "redmi", "poco", "miui", "hyperos")):
        return "Xiaomi"
    if "samsung" in combined or "oneui" in combined:
        return "Samsung"
    if any(k in combined for k in ("huawei", "honor", "emui", "magicos", "harmony")):
        return "Huawei"
    return "Android"


def get_bloat_catalog(oem_family: str, chipset_family: str, skip_packages: Set[str]) -> List[str]:
    base: List[str] = list(COMMON_GOOGLE_AOSP_BLOAT)
    if oem_family == "Xiaomi":
        base.extend(XIAOMI_CORE_BLOAT)
    elif oem_family == "Samsung":
        base.extend(SAMSUNG_CORE_BLOAT)
    elif oem_family == "Huawei":
        base.extend(HUAWEI_CORE_BLOAT)
    base.extend(CHIPSET_BLOAT.get(chipset_family, []))

    blocked = ESSENTIAL_SAFETY_BLACKLIST | skip_packages
    seen: Set[str] = set()
    result: List[str] = []
    for pkg in base:
        if pkg not in blocked and pkg not in seen:
            seen.add(pkg)
            result.append(pkg)
    return sorted(result)


def get_optional_catalog(oem_family: str, skip_packages: Set[str]) -> List[str]:
    blocked = ESSENTIAL_SAFETY_BLACKLIST | skip_packages
    opts = OPTIONAL_UTILITIES_BY_OEM.get(oem_family, OPTIONAL_UTILITIES_BY_OEM["Android"])
    return sorted({p for p in opts if p not in blocked})
