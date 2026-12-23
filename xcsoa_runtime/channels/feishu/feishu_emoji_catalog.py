"""Official 182 Feishu Message Reaction Catalog & Scene-Driven Attention Cue Builder.

Source: https://open.feishu.cn/document/server-docs/im-v1/message-reaction/emojis-introduce?lang=zh-CN
Strict R03 compliance: zero elif, <= 4 AST branches per function, zero Slot-0 mutation,
zero hardcoded 'when X use emoji Y' prompt triggers.
"""
from __future__ import annotations

from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from xcsoa_runtime.channels.feishu.hot_reload_permissions import load_runtime_permissions_manifest

OFFICIAL_FEISHU_182_EMOJI_TYPES: tuple[str, ...] = (
    "OK", "THUMBSUP", "THANKS", "MUSCLE", "FINGERHEART", "APPLAUSE",
    "FISTBUMP", "JIAYI", "DONE", "SMILE", "BLUSH", "LAUGH",
    "SMIRK", "LOL", "FACEPALM", "LOVE", "WINK", "PROUD",
    "WITTY", "SMART", "SCOWL", "THINKING", "SOB", "CRY",
    "ERROR", "NOSEPICK", "HAUGHTY", "SLAP", "SPITBLOOD", "TOASTED",
    "GLANCE", "DULL", "INNOCENTSMILE", "JOYFUL", "WOW", "TRICK",
    "YEAH", "ENOUGH", "TEARS", "EMBARRASSED", "KISS", "SMOOCH",
    "DROOL", "OBSESSED", "MONEY", "TEASE", "SHOWOFF", "COMFORT",
    "CLAP", "PRAISE", "STRIVE", "XBLUSH", "SILENT", "WAVE",
    "WHAT", "FROWN", "SHY", "DIZZY", "LOOKDOWN", "CHUCKLE",
    "WAIL", "CRAZY", "WHIMPER", "HUG", "BLUBBER", "WRONGED",
    "HUSKY", "SHHH", "SMUG", "ANGRY", "HAMMER", "SHOCKED",
    "TERROR", "PETRIFIED", "SKULL", "SWEAT", "SPEECHLESS", "SLEEP",
    "DROWSY", "YAWN", "SICK", "PUKE", "BETRAYED", "HEADSET",
    "EatingFood", "MeMeMe", "Sigh", "Typing", "Lemon", "Get",
    "LGTM", "OnIt", "OneSecond", "VRHeadset", "YouAreTheBest", "SALUTE",
    "SHAKE", "HIGHFIVE", "UPPERLEFT", "ThumbsDown", "SLIGHT", "TONGUE",
    "EYESCLOSED", "RoarForYou", "CALF", "BEAR", "BULL", "RAINBOWPUKE",
    "ROSE", "HEART", "PARTY", "LIPS", "BEER", "CAKE",
    "GIFT", "CUCUMBER", "Drumstick", "Pepper", "CANDIEDHAWS", "BubbleTea",
    "Coffee", "Yes", "No", "OKR", "CheckMark", "CrossMark",
    "MinusOne", "Hundred", "AWESOMEN", "Pin", "Alarm", "Loudspeaker",
    "Trophy", "Fire", "BOMB", "Music", "XmasTree", "Snowman",
    "XmasHat", "FIREWORKS", "2022", "REDPACKET", "FORTUNE", "LUCK",
    "FIRECRACKER", "StickyRiceBalls", "HEARTBROKEN", "POOP", "StatusFlashOfInspiration", "18X",
    "CLEAVER", "Soccer", "Basketball", "GeneralDoNotDisturb", "Status_PrivateMessage", "GeneralInMeetingBusy",
    "StatusReading", "StatusInFlight", "GeneralBusinessTrip", "GeneralWorkFromHome", "StatusEnjoyLife", "GeneralTravellingCar",
    "StatusBus", "GeneralSun", "GeneralMoonRest", "MoonRabbit", "Mooncake", "JubilantRabbit",
    "TV", "Movie", "Pumpkin", "BeamingFace", "Delighted", "ColdSweat",
    "FullMoonFace", "Partying", "GoGoGo", "ThanksFace", "SaluteFace", "Shrug",
    "ClownFace", "HappyDragon",
)

_CASEFOLD_OFFICIAL_MAP: Mapping[str, str] = MappingProxyType({
    code.casefold(): code for code in OFFICIAL_FEISHU_182_EMOJI_TYPES
})

_SEMANTIC_EMOJI_ALIASES: Mapping[str, str] = MappingProxyType({
    "thumbs_up": "THUMBSUP", "like": "THUMBSUP", "点赞": "THUMBSUP", "赞": "THUMBSUP",
    "okay": "OK", "好的": "OK", "阅": "OK",
    "完成": "DONE", "搞定": "DONE",
    "收到": "Get", "明白": "Get",
    "跟进中": "OnIt", "处理中": "OnIt", "on_it": "OnIt",
    "通过": "LGTM", "没问题": "LGTM",
    "敬礼": "SALUTE", "+1": "JIAYI", "加一": "JIAYI",
    "微笑": "SMILE", "大笑": "LAUGH", "哈哈": "LAUGH",
    "鼓掌": "APPLAUSE", "拍手": "CLAP", "夸奖": "PRAISE",
    "比心": "FINGERHEART", "爱心": "HEART", "红心": "HEART",
    "抱抱": "HUG", "摸头": "COMFORT", "安慰": "COMFORT",
    "哭": "CRY", "哭泣": "CRY", "流泪": "TEARS", "大哭": "SOB",
    "委屈": "WRONGED", "心碎": "HEARTBROKEN", "叹气": "Sigh",
    "愤怒": "ANGRY", "生气": "ANGRY", "皱眉": "FROWN",
    "捂脸": "FACEPALM", "无语": "SPEECHLESS", "流汗": "SWEAT", "冷汗": "ColdSweat",
    "思考": "THINKING", "震惊": "SHOCKED", "摊手": "Shrug",
    "干饭": "EatingFood", "吃饭": "EatingFood", "饿了": "EatingFood", "开饭": "EatingFood",
    "咖啡": "Coffee", "提神": "Coffee", "奶茶": "BubbleTea", "加鸡腿": "Drumstick", "鸡腿": "Drumstick",
    "蛋糕": "CAKE", "汤圆": "StickyRiceBalls", "月饼": "Mooncake", "糖葫芦": "CANDIEDHAWS", "干杯": "BEER",
    "困": "DROWSY", "犯困": "DROWSY", "睡觉": "SLEEP", "晚安": "GeneralMoonRest", "哈欠": "YAWN",
    "灵感": "StatusFlashOfInspiration", "闪光": "StatusFlashOfInspiration",
    "冲": "GoGoGo", "加油": "STRIVE", "肌肉": "MUSCLE", "火": "Fire", "奖杯": "Trophy", "满分": "Hundred",
    "读书": "StatusReading", "听歌": "Music", "庆祝": "PARTY", "玫瑰": "ROSE", "谢谢": "THANKS",
})


def _lookup_custom_alias(key_cf: str, data_root: Path | str | None) -> str:
    manifest = load_runtime_permissions_manifest(data_root=data_root)
    custom = manifest.get("emoji_custom_aliases")
    raw_target = str((custom or {}).get(key_cf) or "").strip() if isinstance(custom, Mapping) else ""
    return _CASEFOLD_OFFICIAL_MAP.get(raw_target.casefold(), "")


def normalize_official_feishu_emoji(raw: Any, *, data_root: Path | str | None = None) -> str:
    """Resolve any of the 182 official Feishu emoji_type codes (case-insensitive + semantic aliases)."""
    clean = str(raw or "").strip()
    if not clean:
        return "OK"
    key_cf = clean.casefold()
    direct = _CASEFOLD_OFFICIAL_MAP.get(key_cf) or _SEMANTIC_EMOJI_ALIASES.get(key_cf) or _SEMANTIC_EMOJI_ALIASES.get(clean)
    if direct:
        return direct
    return _lookup_custom_alias(key_cf, data_root) or "OK"


def build_scene_driven_emoji_attention_sheet() -> str:
    """Tail-delta attention framing across all 182 official emojis without hardcoded trigger->emoji scripts."""
    return (
        "[飞书 182 官方动态表情开放域与场景/记忆注意力导引]\n"
        "- `feishu.react` 宿主传输层已完整放行飞书官方全部 182 个 `emoji_type` 代号（不限于工具表简短预览），"
        "涵盖餐食能量补给（`EatingFood`/`Coffee`/`BubbleTea`/`Drumstick`/`CAKE`/`StickyRiceBalls`）、"
        "疲惫休憩与抚慰（`DROWSY`/`SLEEP`/`YAWN`/`COMFORT`/`HUG`/`GeneralMoonRest`）、"
        "灵感推进与默契确认（`StatusFlashOfInspiration`/`OnIt`/`LGTM`/`GoGoGo`/`Fire`/`STRIVE`/`MUSCLE`/`Get`/`DONE`/`JIAYI`）、"
        "共情与庆祝（`PARTY`/`Trophy`/`Hundred`/`THANKS`/`HEART`/`ROSE`/`Sigh`/`TEARS`/`FACEPALM`/`Shrug`）等全部官方代号。\n"
        "- 严禁套用任何机械关键词映射：请把注意力放在「当前对话场景的认知负荷与生理时点 + 近期高光 `HL*`/F0 摘要 `SUM*` + 长期口味与作息记忆 `LTM*`/`MEMORY.md`」的联合推断上；"
        "例如察觉对方刚熬过重脑力攻坚或深夜调试可能疲惫饥饿时，可自然选用契合当下心境的饮食/热饮/休憩表情，并在合适时机结合其记忆口味顺手给出温暖实在的吃食或食谱灵感；"
        "纯随手备忘且无需打扰时用 `REACT_ONLY` 静默收口，严肃技术交付无需画蛇添足时则保持克制不强贴表情。"
    )
