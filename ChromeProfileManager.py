#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ChromeProfileManager.py
=======================
Chrome 用户资料批量管理后端。

直接读写 Chrome 用户数据目录中的配置文件（Local State / Preferences /
Secure Preferences / Bookmarks），实现对 Chrome 用户资料、起始页、扩展程序、
书签等配置的批量创建与修改，并在写入时自动重算 Secure Preferences 的
HMAC-SHA256 完整性签名（保护不被浏览器回滚）。

仅用于管理本机自己的 Chrome 配置。写入前自动做 .bak 备份。

命令行用法:
    python ChromeProfileManager.py dump-profiles
    python ChromeProfileManager.py list-profiles
    python ChromeProfileManager.py create-profile --name "测试" --avatar 27 --seed -205879 --highlight -9272 --fill -9272 --stroke -3652352
    python ChromeProfileManager.py set-homepage --profile "10Muse1" --homepage "https://example.com" --is-new-tabpage 0
    python ChromeProfileManager.py set-session --profile "10Muse1" --restore-on-startup 1 --startup-urls "https://example.com"
    python ChromeProfileManager.py add-bookmark --profile "10Muse1" --name "示例" --url "https://example.com" --bar 1
    python ChromeProfileManager.py add-bookmarks-csv --profile "10Muse1" --file bookmarks.csv
    python ChromeProfileManager.py add-extension --profile "10Muse1" --id abcdef --path "C:/path/ext" --location 4 --state 1
    python ChromeProfileManager.py set-extensions --profile "10Muse1" --file exts.json
    python ChromeProfileManager.py verify --profile "10Muse1"
"""

import argparse
import csv
import json
import os
import re
import shutil
import sys
import hashlib
import hmac
import ctypes
import ctypes.wintypes as wt
from datetime import datetime

# ---------------------------------------------------------------------------
# 路径与常量
# ---------------------------------------------------------------------------

USER_DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", ""),
                             "Google", "Chrome", "User Data")

__version__ = "0.02"

PROFILE_NAME_RE = re.compile(r"^(Default|Profile \d+)$")

# Chrome 官方预配置哈希种子（64 字节，取自 resources.pak IDR_PREF_HASH_SEED_BIN）
PREF_HASH_SEED = bytes.fromhex(
    "e748f336d85ea5f9dcdf25d8f347a65b4cdf667600f02df6724a2af18a212d26"
    "b788a25086910cf3a90313696871f3dc05823730c91df8ba5c4fd9c884b505a8"
)

# 扩展 location 枚举
EXT_LOCATION = {
    1: "INTERNAL（商店/crx 安装）",
    2: "EXTERNAL_PREF（外部偏好安装）",
    3: "EXTERNAL_REGISTRY（注册表安装）",
    4: "UNPACKED（开发者模式加载已解压）",
    5: "COMPONENT（浏览器内置组件）",
    7: "COMMAND_LINE（--load-extension 加载）",
}


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

def now_us():
    """返回 Chrome 使用的微秒时间戳（1336... 风格，自 1601-01-01 起算）。"""
    return str(int((datetime.now().timestamp() + 11644473600) * 1_000_000))


def guid_gen(seed_hex):
    import uuid
    return str(uuid.uuid4()).upper().replace("-", "")[:32] or seed_hex


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def backup_file(path):
    """复制一份 .bak，返回备份路径。"""
    bak = path + ".bak_chrome_mgr"
    shutil.copy2(path, bak)
    return bak


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)
    os.replace(tmp, path)


def profile_dir(profile_name):
    return os.path.join(USER_DATA_DIR, profile_name)


def prefs_path(profile_name):
    return os.path.join(profile_dir(profile_name), "Preferences")


def secure_prefs_path(profile_name):
    return os.path.join(profile_dir(profile_name), "Secure Preferences")


def bookmarks_path(profile_name):
    return os.path.join(profile_dir(profile_name), "Bookmarks")


def is_profile_name(name):
    return bool(PROFILE_NAME_RE.match(name))


def chrome_available():
    return os.path.isdir(USER_DATA_DIR)


# ---------------------------------------------------------------------------
# Chrome JSON 序列化（等价于 Chrome JSONWriter，用于算 MAC）
# ---------------------------------------------------------------------------

def _ser(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int,)):
        return str(value)
    if isinstance(value, float):
        s = repr(value)
        if "." not in s and "e" not in s and "E" not in s:
            s += ".0"
        return s
    if isinstance(value, str):
        out = ['"']
        for ch in value:
            sp = {"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r",
                  "\t": "\\t", "\\": "\\\\", '"': '\\"',
                  "<": "\\u003C", "\u2028": "\\u2028", "\u2029": "\\u2029"}.get(ch)
            if sp is not None:
                out.append(sp)
            elif ord(ch) < 32:
                out.append("\\u00%02x" % ord(ch))
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(value, list):
        return "[" + ",".join(_ser(v) for v in value) + "]"
    if isinstance(value, dict):
        # Chrome 的 base::Value::Dict 按键的字典序遍历，JSONWriter 输出有序键。
        # 我们构造的字典若不排序，序列化结果与 Chrome 不同 → MAC 不匹配 → 被 Chrome 判定为外部篡改并重置。
        return "{" + ",".join(_ser(k) + ":" + _ser(value[k]) for k in sorted(value.keys())) + "}"
    raise TypeError("unsupported: %r" % (type(value),))


def _remove_empty(value):
    if isinstance(value, list):
        out = [_remove_empty(v) for v in value]
        out = [v for v in out if v is not None]
        return out if out else None
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            v2 = _remove_empty(v)
            if v2 is not None:
                out[k] = v2
        return out if out else None
    return value


def value_as_string(value):
    """等价于 Chromium ValueAsString：删空容器 + Chrome JSONWriter 序列化。"""
    if isinstance(value, dict):
        value = _remove_empty(value) or {}
    return _ser(value)


# ---------------------------------------------------------------------------
# device_id 与 MAC
# ---------------------------------------------------------------------------

def get_device_id():
    """计算机账户 SID（等价于 Chromium device_id_win.cc）。"""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    name_buf = ctypes.create_unicode_buffer(256)
    name_len = wt.DWORD(256)
    kernel32.GetComputerNameW(name_buf, ctypes.byref(name_len))
    computer_name = name_buf.value
    sid_buf = (ctypes.c_byte * 68)()
    sid_len = wt.DWORD(68)
    domain_buf = ctypes.create_unicode_buffer(128)
    domain_len = wt.DWORD(128)
    sid_use = wt.DWORD(0)
    advapi32.LookupAccountNameW.argtypes = [
        wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(wt.DWORD),
        wt.LPWSTR, ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
    advapi32.LookupAccountNameW.restype = wt.BOOL
    ok = advapi32.LookupAccountNameW(
        None, computer_name, sid_buf, ctypes.byref(sid_len),
        domain_buf, ctypes.byref(domain_len), ctypes.byref(sid_use))
    if not ok:
        domain_buf = ctypes.create_unicode_buffer(domain_len.value or 128)
        domain_len = wt.DWORD(domain_len.value or 128)
        ok = advapi32.LookupAccountNameW(
            None, computer_name, sid_buf, ctypes.byref(sid_len),
            domain_buf, ctypes.byref(domain_len), ctypes.byref(sid_use))
    if not ok:
        raise RuntimeError("LookupAccountNameW 失败")
    advapi32.ConvertSidToStringSidA.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidA.restype = wt.BOOL
    str_ptr = ctypes.c_void_p()
    if not advapi32.ConvertSidToStringSidA(sid_buf, ctypes.byref(str_ptr)):
        raise RuntimeError("ConvertSidToStringSidA 失败")
    try:
        return ctypes.string_at(str_ptr).decode("ascii")
    finally:
        kernel32.LocalFree(str_ptr)


def calc_mac(device_id, path, value):
    """计算一条偏好路径的 HMAC（大写十六进制）。"""
    msg = device_id.encode() + path.encode() + value_as_string(value).encode()
    return hmac.new(PREF_HASH_SEED, msg, hashlib.sha256).hexdigest().upper()


def calc_super_mac(device_id, macs_dict):
    """计算覆盖整个 protection.macs 的 super_mac。"""
    msg = device_id.encode() + value_as_string(macs_dict).encode()
    return hmac.new(PREF_HASH_SEED, msg, hashlib.sha256).hexdigest().upper()


def update_macs(sp, device_id, paths_to_sign):
    """
    对 Secure Preferences 中已写入的新值重算对应 MAC，
    并刷新 super_mac。paths_to_sign 为 [(path, value), ...]。
    """
    macs = sp.setdefault("protection", {}).setdefault("macs", {})
    for path, value in paths_to_sign:
        parts = path.split(".")
        cur = macs
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = calc_mac(device_id, path, value)
    sp["protection"]["super_mac"] = calc_super_mac(device_id, macs)
    return sp


# ---------------------------------------------------------------------------
# 资料列表
# ---------------------------------------------------------------------------

def read_local_state():
    return load_json(os.path.join(USER_DATA_DIR, "Local State"), {})


def list_profiles():
    ls = read_local_state()
    order = ls.get("profile", {}).get("profiles_order", [])
    info = ls.get("profile", {}).get("info_cache", {})
    result = []
    for name in order:
        meta = info.get(name, {})
        # 目录存在性
        d = profile_dir(name)
        result.append({
            "name": name,
            "display_name": meta.get("name", name),
            "shortcut_name": meta.get("shortcut_name", meta.get("name", name)),
            "avatar": meta.get("avatar_icon", ""),
            "is_default_avatar": bool(meta.get("is_using_default_avatar", True)),
            "seed": meta.get("profile_color_seed"),
            "highlight": meta.get("profile_highlight_color"),
            "fill": meta.get("default_avatar_fill_color"),
            "stroke": meta.get("default_avatar_stroke_color"),
            "metrics_bucket": meta.get("metrics_bucket_index"),
            "has_dir": os.path.isdir(d),
        })
    # 补充 Local State 里没有登记但目录存在的情况
    if os.path.isdir(USER_DATA_DIR):
        for n in sorted(os.listdir(USER_DATA_DIR)):
            if PROFILE_NAME_RE.match(n) and n not in order:
                info2 = info.get(n, {})
                result.append({
                    "name": n,
                    "display_name": info2.get("name", n),
                    "shortcut_name": info2.get("shortcut_name", n),
                    "avatar": info2.get("avatar_icon", ""),
                    "is_default_avatar": bool(info2.get("is_using_default_avatar", True)),
                    "seed": info2.get("profile_color_seed"),
                    "highlight": info2.get("profile_highlight_color"),
                    "fill": info2.get("default_avatar_fill_color"),
                    "stroke": info2.get("default_avatar_stroke_color"),
                    "metrics_bucket": info2.get("metrics_bucket_index"),
                    "has_dir": True,
                })
    return result


# ---------------------------------------------------------------------------
# 创建资料
# ---------------------------------------------------------------------------

def create_profile(name, display_name=None, avatar=26, seed=None,
                   highlight=None, fill=None, stroke=None,
                   metrics_bucket=None, create_files=True):
    """
    创建（注册）一个 Chrome 用户资料：
    - 写入 Local State 的 info_cache 与 profiles_order
    - 可选创建空的 Preferences / Secure Preferences / Bookmarks 目录
    """
    if not PROFILE_NAME_RE.match(name):
        raise ValueError("资料名必须是 Default 或 Profile N")
    if os.path.exists(profile_dir(name)) and create_files:
        raise ValueError("目录已存在：%s" % profile_dir(name))

    if seed is None:
        import random
        seed = random.randint(-2**31, 2**31)
    info = {
        "active_time": 0,
        "avatar_icon": avatar if isinstance(avatar, str)
                       else "chrome://theme/IDR_PROFILE_AVATAR_%d" % int(avatar),
        "is_using_default_avatar": False,
        "is_using_default_name": False,
        "profile_color_seed": seed,
        "profile_highlight_color": highlight if highlight is not None else seed,
        "default_avatar_fill_color": fill if fill is not None else highlight,
        "default_avatar_stroke_color": stroke if stroke is not None else seed,
        "metrics_bucket_index": metrics_bucket or (max(
            [p.get("metrics_bucket_index", 0) for p in list_profiles()] or [0]) + 1),
        "name": display_name or name,
        "shortcut_name": display_name or name,
    }
    ls = read_local_state()
    cache = ls.setdefault("profile", {}).setdefault("info_cache", {})
    if name in cache:
        raise ValueError("资料已注册：%s" % name)
    cache[name] = info
    order = ls["profile"].setdefault("profiles_order", [])
    if name not in order:
        order.append(name)
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)

    if create_files:
        ensure_dir(profile_dir(name))
        for fname, init in [
            ("Preferences", {}),
            ("Secure Preferences", {"protection": {"macs": {}, "super_mac": ""}}),
            ("Bookmarks", {"checksum": "", "roots": {
                "bookmark_bar": {"children": [], "date_added": now_us(),
                                 "date_last_used": "0", "date_modified": now_us(),
                                 "guid": "0bc5d13f-2cba-5d74-951f-3f233fe6c908",
                                 "id": "1", "name": "书签栏", "type": "folder"},
                "other": {"children": [], "date_added": now_us(),
                          "date_last_used": "0", "date_modified": "0",
                          "guid": "82b081ec-3dd3-529c-8475-ab6c345dd90dd".replace("dd90dd", "dd90dd"),
                          "id": "2", "name": "其他书签", "type": "folder"},
                "synced": {"children": [], "date_added": now_us(),
                           "date_last_used": "0", "date_modified": "0",
                           "guid": "4cf2e351-0e85-532b-bb37-df045d8f8d0f",
                           "id": "3", "name": "移动设备书签", "type": "folder"},
            }, "version": 1}),
        ]:
            p = os.path.join(profile_dir(name), fname)
            if not os.path.exists(p):
                save_json(p, init)
    return info


# ---------------------------------------------------------------------------
# 起始页 / 会话
# ---------------------------------------------------------------------------

def set_homepage(profile_name, homepage=None, is_new_tabpage=None):
    """修改 homepage / homepage_is_newtabpage（写 Secure Preferences）。"""
    sp = load_json(secure_prefs_path(profile_name), {})
    changed = []
    if homepage is not None:
        sp["homepage"] = homepage
        changed.append(("homepage", homepage))
    if is_new_tabpage is not None:
        sp["homepage_is_newtabpage"] = 1 if int(is_new_tabpage) else 0
        changed.append(("homepage_is_newtabpage", 1 if int(is_new_tabpage) else 0))
    if not changed:
        return {"changed": 0}
    device_id = get_device_id()
    sp = update_macs(sp, device_id, changed)
    backup_file(secure_prefs_path(profile_name))
    save_json(secure_prefs_path(profile_name), sp)
    return {"changed": len(changed), "paths": [p for p, _ in changed]}


def set_session(profile_name, restore_on_startup=None, startup_urls=None):
    """修改会话恢复配置（写 Secure Preferences）。"""
    sp = load_json(secure_prefs_path(profile_name), {})
    changed = []
    session = sp.setdefault("session", {})
    if restore_on_startup is not None:
        v = int(restore_on_startup)
        session["restore_on_startup"] = v
        changed.append(("session.restore_on_startup", v))
    if startup_urls is not None:
        if isinstance(startup_urls, str):
            startup_urls = [u.strip() for u in startup_urls.split(",") if u.strip()]
        session["startup_urls"] = startup_urls
        changed.append(("session.startup_urls", startup_urls))
    if not changed:
        return {"changed": 0}
    device_id = get_device_id()
    sp = update_macs(sp, device_id, changed)
    backup_file(secure_prefs_path(profile_name))
    save_json(secure_prefs_path(profile_name), sp)
    return {"changed": len(changed), "paths": [p for p, _ in changed]}


# ---------------------------------------------------------------------------
# 书签
# ---------------------------------------------------------------------------

GUID_FOLDER = {
    "bookmark_bar": "0bc5d13f-2cba-5d74-951f-3f233fe6c908",
    "other": "82b081ec-3dd3-529c-8475-ab6c345dd90dd",
    "synced": "4cf2e351-0e85-532b-bb37-df045d8f8d0f",
}


def _next_id(bm, roots):
    ids = set()
    for key, node in roots.items():
        ids.add(int(node.get("id", 0)))
        _collect_ids(node.get("children", []), ids)
    for n in range(1, 100000):
        if n not in ids:
            return n
    return 100000


def _collect_ids(children, ids):
    for c in children:
        if c.get("type") == "folder":
            ids.add(int(c.get("id", 0)))
            _collect_ids(c.get("children", []), ids)
        else:
            ids.add(int(c.get("id", 0)))


def _new_bookmark(name, url, bm_id):
    return {
        "date_added": now_us(),
        "date_last_used": "0",
        "date_modified": now_us(),
        "guid": guid_gen(bm_id),
        "id": str(bm_id),
        "name": name,
        "type": "url",
        "url": url,
    }


def add_bookmark(profile_name, name, url, bar=True):
    """新增一条书签。bar=True 放入书签栏，否则放入其他书签。"""
    path = bookmarks_path(profile_name)
    bm = load_json(path, {"checksum": "", "roots": {}, "version": 1})
    roots = bm.setdefault("roots", {})
    key = "bookmark_bar" if bar else "other"
    folder = roots.setdefault(key, {
        "children": [], "date_added": now_us(), "date_last_used": "0",
        "date_modified": now_us(), "guid": GUID_FOLDER[key],
        "id": str(1 if key == "bookmark_bar" else 2),
        "name": "书签栏" if key == "bookmark_bar" else "其他书签",
        "type": "folder"})
    nid = _next_id(bm, roots)
    folder.setdefault("children", []).append(_new_bookmark(name, url, nid))
    backup_file(path)
    save_json(path, bm)
    return {"added": 1, "id": nid, "bar": key}


def add_bookmarks_csv(profile_name, file_path, bar=True):
    """从 CSV 批量添加书签。CSV 两列：名称,URL（可带表头）。"""
    with open(file_path, "r", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        rows = [(r[0].strip(), r[1].strip()) for r in reader
                if len(r) >= 2 and r[0].strip() and r[1].strip()]
    if not rows:
        return {"added": 0}
    path = bookmarks_path(profile_name)
    bm = load_json(path, {"checksum": "", "roots": {}, "version": 1})
    roots = bm.setdefault("roots", {})
    key = "bookmark_bar" if bar else "other"
    folder = roots.setdefault(key, {
        "children": [], "date_added": now_us(), "date_last_used": "0",
        "date_modified": now_us(), "guid": GUID_FOLDER[key],
        "id": str(1 if key == "bookmark_bar" else 2),
        "name": "书签栏" if key == "bookmark_bar" else "其他书签",
        "type": "folder"})
    nid = _next_id(bm, roots)
    added = []
    for name, url in rows:
        added.append(_new_bookmark(name, url, nid))
        folder.setdefault("children", []).append(added[-1])
    backup_file(path)
    save_json(path, bm)
    return {"added": len(added), "bar": key}


def list_bookmarks(profile_name, max_depth=3):
    bm = load_json(bookmarks_path(profile_name), {"roots": {}})
    out = []
    for key, node in bm.get("roots", {}).items():
        out.append({"folder": key, "name": node.get("name"),
                    "count": _count(node.get("children", []))})
        for c in node.get("children", [])[:max_depth * 10]:
            if c.get("type") == "url":
                out.append({"folder": key, "name": c.get("name"), "url": c.get("url")})
    return out


def _count(children):
    n = 0
    for c in children:
        if c.get("type") == "folder":
            n += _count(c.get("children", []))
        else:
            n += 1
    return n


# ---------------------------------------------------------------------------
# 扩展程序
# ---------------------------------------------------------------------------

def set_extension(profile_name, ext_id, path=None, location=None,
                  state=None, disable_reasons=None, name=None):
    """新增或修改一条扩展注册项（写 Secure Preferences，含签名）。"""
    sp = load_json(secure_prefs_path(profile_name), {})
    settings = sp.setdefault("extensions", {}).setdefault("settings", {})
    entry = settings.setdefault(ext_id, {})
    if path is not None:
        entry["path"] = path
    if location is not None:
        entry["location"] = int(location)
    if state is not None:
        entry["state"] = int(state)
    if disable_reasons is not None:
        entry["disable_reasons"] = list(disable_reasons) if disable_reasons else []
    if name is not None and entry.get("manifest"):
        entry["manifest"]["name"] = name
    entry.setdefault("location", 4)
    entry.setdefault("state", 1)
    entry.setdefault("disable_reasons", [])
    entry.setdefault("path", "")
    entry.setdefault("creation_flags", 0)
    entry.setdefault("first_install_time", now_us())
    entry.setdefault("last_update_time", now_us())
    entry.setdefault("account_extension_type", 0)
    entry.setdefault("active_permissions", [])
    entry.setdefault("granted_permissions", [])
    entry.setdefault("commands", {})
    entry.setdefault("content_settings", [])
    entry.setdefault("incognito_content_settings", [])
    entry.setdefault("incognito_preferences", [])
    entry.setdefault("from_webstore", False)
    entry.setdefault("has_started_service_worker", False)
    entry.setdefault("last_loaded_browser_version", "")
    if "manifest" not in entry:
        entry["manifest"] = {}
    if name is not None:
        entry["manifest"]["name"] = name

    device_id = get_device_id()
    sp = update_macs(sp, device_id, [("extensions.settings.%s" % ext_id, entry)])
    backup_file(secure_prefs_path(profile_name))
    save_json(secure_prefs_path(profile_name), sp)
    return {"updated": ext_id, "location": entry["location"], "state": entry["state"]}


def set_extensions_batch(profile_name, items):
    """items: [{id, path, location, state, disable_reasons, name}, ...]"""
    sp = load_json(secure_prefs_path(profile_name), {})
    settings = sp.setdefault("extensions", {}).setdefault("settings", {})
    changes = []
    for it in items:
        eid = it.get("id") or it.get("extension_id")
        if not eid:
            continue
        entry = settings.setdefault(eid, {})
        entry.update({k: v for k, v in it.items() if k != "id" and k != "extension_id"})
        entry.setdefault("location", it.get("location", 4))
        entry.setdefault("state", it.get("state", 1))
        entry.setdefault("disable_reasons", it.get("disable_reasons", []) or [])
        entry.setdefault("path", it.get("path", ""))
        entry.setdefault("creation_flags", 0)
        entry.setdefault("first_install_time", now_us())
        entry.setdefault("last_update_time", now_us())
        entry.setdefault("account_extension_type", 0)
        entry.setdefault("active_permissions", [])
        entry.setdefault("granted_permissions", [])
        entry.setdefault("commands", {})
        entry.setdefault("content_settings", [])
        entry.setdefault("incognito_content_settings", [])
        entry.setdefault("incognito_preferences", [])
        entry.setdefault("from_webstore", False)
        entry.setdefault("has_started_service_worker", False)
        entry.setdefault("last_loaded_browser_version", "")
        entry.setdefault("manifest", {})
        if it.get("name"):
            entry["manifest"]["name"] = it["name"]
        changes.append(("extensions.settings.%s" % eid, entry))
    if not changes:
        return {"updated": 0}
    device_id = get_device_id()
    sp = update_macs(sp, device_id, changes)
    backup_file(secure_prefs_path(profile_name))
    save_json(secure_prefs_path(profile_name), sp)
    return {"updated": len(changed)}


def list_extensions(profile_name):
    sp = load_json(secure_prefs_path(profile_name), {})
    out = []
    for eid, entry in sp.get("extensions", {}).get("settings", {}).items():
        out.append({
            "id": eid,
            "path": entry.get("path", ""),
            "location": entry.get("location"),
            "state": entry.get("state"),
            "disable_reasons": entry.get("disable_reasons", []),
            "name": (entry.get("manifest", {}) or {}).get("name", ""),
        })
    return out


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------

def _lookup_value(sp, path):
    """按点分路径在 Secure Preferences 顶层取实际值（递归字典）。"""
    parts = path.split(".")
    cur = sp
    for p in parts:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur


def verify_secure_prefs(profile_name):
    sp = load_json(secure_prefs_path(profile_name), {})
    macs = sp.get("protection", {}).get("macs", {})
    device_id = get_device_id()
    results = []

    def _walk(mac_node, path):
        """递归校验 macs 树与 Secure Preferences 对应值。"""
        if not isinstance(mac_node, dict):
            return
        for k, v in mac_node.items():
            p = path + k
            if isinstance(v, dict):
                _walk(v, p + ".")
            elif isinstance(v, str) and re.fullmatch(r"[0-9A-Fa-f]{64}", v):
                if k.endswith("_encrypted_hash") or k.endswith("_hash"):
                    continue
                actual = _lookup_value(sp, p)
                if actual is None:
                    continue
                computed = calc_mac(device_id, p, actual)
                results.append((p, "OK" if v.upper() == computed else "MISMATCH",
                                v[:16], computed[:16]))

    _walk(macs, "")

    # super_mac
    stored_super = sp.get("protection", {}).get("super_mac")
    if stored_super:
        computed_super = calc_super_mac(device_id, macs)
        results.append(("super_mac", "OK" if stored_super.upper() == computed_super else "MISMATCH",
                        stored_super[:16], computed_super[:16]))
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    if "--serve" in sys.argv:
        idx = sys.argv.index("--serve")
        rest = sys.argv[idx + 1:]
        port = 8765
        for i, a in enumerate(rest):
            if a == "--port" and i + 1 < len(rest):
                port = int(rest[i + 1])
        serve_main(port)
        return

    parser = argparse.ArgumentParser(description="Chrome 用户资料批量管理")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list-profiles", help="列出所有资料")
    p = sub.add_parser("verify", help="校验签名")
    p.add_argument("--profile", required=True)
    p = sub.add_parser("create-profile", help="创建资料")
    p.add_argument("--name", required=True)
    p.add_argument("--display-name")
    p.add_argument("--avatar", default="26")
    p.add_argument("--seed", type=int)
    p.add_argument("--highlight", type=int)
    p.add_argument("--fill", type=int)
    p.add_argument("--stroke", type=int)
    p.add_argument("--metrics-bucket", type=int)
    p.add_argument("--no-files", action="store_true")

    p = sub.add_parser("set-homepage", help="设置起始页")
    p.add_argument("--profile", required=True)
    p.add_argument("--homepage")
    p.add_argument("--is-new-tabpage", type=int, choices=[0, 1])

    p = sub.add_parser("set-session", help="设置会话恢复")
    p.add_argument("--profile", required=True)
    p.add_argument("--restore-on-startup", type=int)
    p.add_argument("--startup-urls")

    p = sub.add_parser("add-bookmark", help="添加书签")
    p.add_argument("--profile", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--bar", type=int, default=1)

    p = sub.add_parser("add-bookmarks-csv", help="CSV 批量书签")
    p.add_argument("--profile", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--bar", type=int, default=1)

    p = sub.add_parser("list-bookmarks", help="列出书签")
    p.add_argument("--profile", required=True)

    p = sub.add_parser("set-extension", help="设置单个扩展")
    p.add_argument("--profile", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--path")
    p.add_argument("--location", type=int)
    p.add_argument("--state", type=int)
    p.add_argument("--disable-reasons")
    p.add_argument("--name")

    p = sub.add_parser("set-extensions", help="JSON 批量扩展")
    p.add_argument("--profile", required=True)
    p.add_argument("--file", required=True)

    p = sub.add_parser("list-extensions", help="列出扩展")
    p.add_argument("--profile", required=True)

    args = parser.parse_args()

    if not chrome_available():
        print(json.dumps({"error": "未找到 Chrome 用户数据目录：%s" % USER_DATA_DIR},
                         ensure_ascii=False))
        sys.exit(1)

    try:
        if args.cmd == "list-profiles":
            print(json.dumps(list_profiles(), ensure_ascii=False, indent=2))
        elif args.cmd == "create-profile":
            info = create_profile(
                args.name, args.display_name, args.avatar, args.seed,
                args.highlight, args.fill, args.stroke,
                args.metrics_bucket, not args.no_files)
            print(json.dumps({"created": args.name, "info": info}, ensure_ascii=False, indent=2))
        elif args.cmd == "set-homepage":
            print(json.dumps(set_homepage(args.profile, args.homepage,
                                          args.is_new_tabpage), ensure_ascii=False))
        elif args.cmd == "set-session":
            print(json.dumps(set_session(args.profile, args.restore_on_startup,
                                         args.startup_urls), ensure_ascii=False))
        elif args.cmd == "add-bookmark":
            print(json.dumps(add_bookmark(args.profile, args.name, args.url,
                                          bool(args.bar)), ensure_ascii=False))
        elif args.cmd == "add-bookmarks-csv":
            print(json.dumps(add_bookmarks_csv(args.profile, args.file,
                                               bool(args.bar)), ensure_ascii=False))
        elif args.cmd == "list-bookmarks":
            print(json.dumps(list_bookmarks(args.profile), ensure_ascii=False, indent=2))
        elif args.cmd == "set-extension":
            reasons = None
            if args.disable_reasons is not None:
                reasons = [int(x) for x in args.disable_reasons.split(",") if x.strip()]
            print(json.dumps(set_extension(args.profile, args.id, args.path,
                                           args.location, args.state, reasons,
                                           args.name), ensure_ascii=False))
        elif args.cmd == "set-extensions":
            with open(args.file, "r", encoding="utf-8") as f:
                items = json.load(f)
            print(json.dumps(set_extensions_batch(args.profile, items),
                             ensure_ascii=False))
        elif args.cmd == "list-extensions":
            print(json.dumps(list_extensions(args.profile), ensure_ascii=False, indent=2))
        elif args.cmd == "verify":
            print(json.dumps({"results": verify_secure_prefs(args.profile)},
                             ensure_ascii=False, indent=2))
    except Exception as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False))
        sys.exit(1)


# ---------------------------------------------------------------------------
# HTTP API 服务（配合 ui/index.html 使用：python ChromeProfileManager.py --serve）
# ---------------------------------------------------------------------------

import http.server
import socketserver
import subprocess
import threading
import time
import random as _random
import winreg

# 隐藏子进程控制台窗口（打包成无窗口 exe 后，调用 powershell 会闪黑框）
SUBPROCESS_FLAGS = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0

# 打包成 exe 后：数据（备份/模板）放 exe 旁边，UI 资源从解包目录读取
if getattr(sys, "frozen", False):
    SCRIPT_DIR = os.path.dirname(sys.executable)
    _RESOURCE_BASE = getattr(sys, "_MEIPASS", SCRIPT_DIR)
else:
    SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
    _RESOURCE_BASE = SCRIPT_DIR
UI_DIR = os.path.join(_RESOURCE_BASE, "ui")
BACKUP_ROOT = os.path.join(SCRIPT_DIR, "backups")
TEMPLATE_DIR = os.path.join(SCRIPT_DIR, "templates")
HISTORY_FILE = os.path.join(BACKUP_ROOT, "history.json")
PROF_FILES = ["Preferences", "Secure Preferences", "Bookmarks"]
WEBSTORE_UPDATE_URL = "https://clients2.google.com/service/update2/crx"
CHROME_PATHS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
]


def find_chrome_exe():
    for p in CHROME_PATHS:
        if os.path.isfile(p):
            return p
    return None


def _total_bookmarks(profile_name):
    bm = load_json(bookmarks_path(profile_name), {"roots": {}})
    return sum(_count(node.get("children", [])) for node in bm.get("roots", {}).values())


def _format_last_used(active_time):
    try:
        v = float(active_time)
        if v <= 0:
            return "—"
        if v > 1e12:
            # Chrome 旧格式：自 1601 起的微秒
            ts = v / 1e6 - 11644473600
        else:
            # Chrome 新格式：Unix 秒级时间戳
            ts = v
        if ts <= 0:
            return "—"
        dt = datetime.fromtimestamp(ts)
        today = datetime.now().date()
        if dt.date() == today:
            return "今天 " + dt.strftime("%H:%M")
        if (today - dt.date()).days == 1:
            return "昨天 " + dt.strftime("%H:%M")
        return dt.strftime("%m月%d日 %H:%M")
    except Exception:
        return "—"


_RUNNING_CACHE = {"ts": 0.0, "data": {}}
_RUNNING_LOCK = threading.Lock()


def _parse_profile_flag(line):
    """从命令行解析 --profile-directory 的值。
    兼容三种形式：--profile-directory="Profile 1"、
    "--profile-directory=Profile 1"（整参数带引号）、--profile-directory=Profile1。"""
    clean = line.replace('"', '')
    m = re.search(r"--profile-directory=(.*?)(?=\s--|$)", clean)
    if m:
        v = m.group(1).strip()
        return v or None
    return None


def get_running_profiles(force=False):
    """查询 chrome.exe：按命令行判断哪些资料在运行；区分有窗口/仅后台进程。
    多线程（ThreadingTCPServer）下必须加锁，避免并发 PowerShell 查询与缓存竞态。"""
    now = time.time()
    with _RUNNING_LOCK:
        if not force and now - _RUNNING_CACHE["ts"] < 3:
            return dict(_RUNNING_CACHE["data"])
    out = {}
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "$w=@{};"
             "Get-Process chrome -ErrorAction SilentlyContinue | "
             "Where-Object { $_.MainWindowHandle -ne 0 } | "
             "ForEach-Object { $w[[string]$_.Id]=$true };"
             "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
             "ForEach-Object { Write-Output ('PROC ' + $_.ProcessId + ' ' + "
             "$(if ($w.ContainsKey([string]$_.ProcessId)) {'1'} else {'0'}) + ' ' + $_.CommandLine) };"
             "$pc = (Get-Process chrome -ErrorAction SilentlyContinue | Measure-Object).Count;"
             "Write-Output ('__STAT__ ' + $w.Count + ' ' + $pc)"],
            capture_output=True, text=True, timeout=25,
            creationflags=SUBPROCESS_FLAGS)
        windows = background = 0
        for line in (r.stdout or "").splitlines():
            if line.startswith("__STAT__"):
                parts = line.split()
                if len(parts) >= 3:
                    windows, procs = int(parts[1]), int(parts[2])
                    background = procs > 0 and windows == 0
                continue
            if line.startswith("PROC "):
                rest = line[5:]
                parts = rest.split(" ", 2)
                if len(parts) < 3:
                    continue
                has_window = parts[1] == "1"
                cmdline = parts[2]
                if "--profile-directory" in cmdline:
                    if has_window:
                        name = _parse_profile_flag(cmdline)
                        if name:
                            out[name] = True
                elif has_window:
                    out["Default"] = True
        out["__windows__"] = windows
        out["__background__"] = background
        out["__chrome_running__"] = windows > 0
    except Exception:
        pass
    with _RUNNING_LOCK:
        _RUNNING_CACHE["ts"] = now
        _RUNNING_CACHE["data"] = out
    return out


def api_state(force=False):
    running = get_running_profiles(force=force)
    result = []
    for p in list_profiles():
        n = p["name"]
        result.append({
            "name": n,
            "display_name": p["display_name"],
            "avatar": p["avatar"],
            "seed": p["seed"],
            "highlight": p["highlight"],
            "ext_count": len(list_extensions(n)),
            "bookmark_count": _total_bookmarks(n),
            "last": _format_last_used(
                read_local_state().get("profile", {}).get("info_cache", {})
                .get(n, {}).get("active_time", 0)),
            "running": bool(running.get(n, False)),
        })
    return {"profiles": result,
            "chrome_running": running.get("__chrome_running__", False),
            "background_process": running.get("__background__", False),
            "windows": running.get("__windows__", 0),
            "template_bookmarks": _total_bookmarks("Default"),
            "chrome_exe": find_chrome_exe()}


# ---- 备份 / 回滚 / 操作记录 ----

def backup_profiles(names):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    bdir = os.path.join(BACKUP_ROOT, "backup_" + ts)
    total = 0
    for n in names:
        pd = os.path.join(bdir, n.replace(" ", "_"))
        os.makedirs(pd, exist_ok=True)
        for f in PROF_FILES:
            src = os.path.join(profile_dir(n), f)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(pd, f))
                total += os.path.getsize(src)
    return {"id": os.path.basename(bdir), "size": total, "profiles": list(names)}


def get_history():
    return load_json(HISTORY_FILE, [])


def log_history(entry):
    h = get_history()
    h.insert(0, entry)
    ensure_dir(BACKUP_ROOT)
    save_json(HISTORY_FILE, h)


def rollback_backup(bid):
    ensure_chrome_closed()
    bdir = os.path.join(BACKUP_ROOT, bid)
    if not os.path.isdir(bdir):
        raise ValueError("备份不存在：%s" % bid)
    restored = 0
    for d in os.listdir(bdir):
        if not re.fullmatch(r"(Default|Profile_\d+)", d):
            continue
        pd = os.path.join(bdir, d)
        target = os.path.join(USER_DATA_DIR, d.replace("_", " "))
        for f in PROF_FILES:
            src = os.path.join(pd, f)
            if os.path.exists(src):
                os.makedirs(target, exist_ok=True)
                dst = os.path.join(target, f)
                if os.path.exists(dst):
                    backup_file(dst)
                shutil.copy2(src, dst)
                restored += 1
    return {"restored": restored}


def verify_all(names):
    out = {}
    for n in names:
        res = verify_secure_prefs(n)
        ok = sum(1 for r in res if r[1] == "OK")
        bad = sum(1 for r in res if r[1] != "OK")
        out[n] = {"ok": ok, "bad": bad}
    return out


# ---- 批量操作实现 ----

def _write_prefs(profile_name, updater):
    p = load_json(prefs_path(profile_name), {})
    updater(p)
    backup_file(prefs_path(profile_name))
    save_json(prefs_path(profile_name), p)


def apply_startup(names, payload):
    mode = payload.get("mode")            # 1 新标签页 / 4 继续 / 5 网址组
    urls = [u for u in (payload.get("urls") or []) if u.strip()]
    ntp = payload.get("ntp") or {}
    out = {"backup": backup_profiles(names), "profiles": {}}
    for n in names:
        r = {}
        if mode == 5:
            r.update(set_session(n, 5, urls))
        elif mode in (1, 4):
            r.update(set_session(n, mode, []))
        if ntp:
            def upd(p):
                if "show_bookmarks" in ntp:
                    p.setdefault("bookmark_bar", {})["show_on_all_tabs"] = bool(ntp["show_bookmarks"])
                if "show_shortcuts" in ntp:
                    p.setdefault("ntp", {})["shortcut_visibility"] = 1 if ntp["show_shortcuts"] else 2
            _write_prefs(n, upd)
            r["ntp"] = True
        out["profiles"][n] = r
    return out


def set_registry_ext(ext_id, install=True):
    key_path = r"Software\Google\Chrome\Extensions\%s" % ext_id
    if install:
        k = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "update_url", 0, winreg.REG_SZ, WEBSTORE_UPDATE_URL)
        winreg.CloseKey(k)
    else:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
        except OSError:
            pass


def _remove_extension_entry(profile_name, ext_id):
    sp = load_json(secure_prefs_path(profile_name), {})
    settings = sp.get("extensions", {}).get("settings", {})
    removed = False
    if ext_id in settings:
        del settings[ext_id]
        removed = True
    macs = sp.get("protection", {}).get("macs", {})
    ext_node = macs.get("extensions", {})
    st = ext_node.get("settings", {})
    if ext_id in st:
        del st[ext_id]
        removed = True
    device_id = get_device_id()
    sp = update_macs(sp, device_id, [])
    backup_file(secure_prefs_path(profile_name))
    save_json(secure_prefs_path(profile_name), sp)
    return removed


def generate_id_for_path(path):
    """等价 Chromium crx_file::GenerateIdForPath：
    未打包扩展的真实 ID = SHA256(小写规范路径) 前 16 字节映射到 a-p。"""
    raw = os.path.normpath(path).replace("/", "\\").lower()
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return "".join(chr(ord("a") + int(ch, 16)) for ch in digest)


def apply_extensions(names, items, pinned=None):
    out = {"backup": backup_profiles(names), "profiles": {}}
    webstore_ids = []
    enabled_ids = []
    # 为未打包路径补全真实扩展 ID（Chrome 由路径哈希生成）
    for it in items:
        if not (it.get("id") or "").strip() and it.get("path"):
            try:
                it["id"] = generate_id_for_path(it["path"])
                it["from_webstore"] = False
            except Exception:
                pass
    for it in items:
        eid = (it.get("id") or "").strip()
        action = int(it.get("action", 4))
        if not eid or action == 4:
            continue
        if action == 0 and it.get("from_webstore"):
            set_registry_ext(eid, True)
            webstore_ids.append(eid)
        for n in names:
            r = out["profiles"].setdefault(n, {})
            if action == 3:
                r.setdefault("removed", []).append(eid)
                _remove_extension_entry(n, eid)
            elif action in (0, 1):
                set_extension(n, eid,
                              path=it.get("path") or None,
                              location=1 if it.get("from_webstore") else 4,
                              state=1, disable_reasons=[], name=it.get("name"))
                r.setdefault("enabled", []).append(eid)
                if eid not in enabled_ids:
                    enabled_ids.append(eid)
            elif action == 2:
                set_extension(n, eid, state=0, disable_reasons=[1], name=it.get("name"))
                r.setdefault("disabled", []).append(eid)
    if webstore_ids:
        out["registry_installed"] = webstore_ids
    if pinned is not None:
        for n in names:
            def upd(p):
                p.setdefault("extensions", {})["pinned_extensions"] = list(enabled_ids)
            _write_prefs(n, upd)
        out["pinned"] = enabled_ids
    return out


def _walk_urls(children):
    for c in children or []:
        if c.get("type") == "url" and c.get("url"):
            yield c.get("name", ""), c.get("url")
        elif c.get("type") == "folder":
            for x in _walk_urls(c.get("children", [])):
                yield x


def _html_to_roots(html):
    """解析 Netscape bookmarks.html 为伪书签根结构。"""
    items = []
    for m in re.finditer(r'<A\s+HREF="([^"]+)"[^>]*>(.*?)</A>', html, re.I | re.S):
        url = m.group(1)
        name = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        items.append({"type": "url", "name": name or url, "url": url})
    return {"roots": {
        "bookmark_bar": {"children": items, "type": "folder", "name": "书签栏"},
        "other": {"children": [], "type": "folder", "name": "其他书签"},
    }}


def apply_bookmarks(names, payload):
    src_name = payload.get("source_profile", "Default")
    mode = payload.get("mode", "merge")   # merge / append / overwrite
    dedup = payload.get("dedup", True)
    out = {"backup": backup_profiles([n for n in names if n != src_name] or names),
           "profiles": {}}
    if payload.get("html"):
        src = _html_to_roots(payload["html"])
        src_name = None
    for n in names:
        if mode == "overwrite" and src_name and n == src_name:
            continue
        if payload.get("html"):
            src = _html_to_roots(payload["html"])
        else:
            src = load_json(bookmarks_path(src_name), {"roots": {}})
        tgt = load_json(bookmarks_path(n), {"checksum": "", "roots": {}, "version": 1})
        roots = tgt.setdefault("roots", {})
        added, skipped, removed = 0, 0, 0
        if mode == "overwrite":
            existing_urls = set(u for _, u in _walk_urls(
                [c for r in roots.values() for c in r.get("children", [])]))
            for key, node in src.get("roots", {}).items():
                import copy as _copy
                roots[key] = _copy.deepcopy(node)
            removed = existing_urls and len(existing_urls) or 0
            added = sum(1 for _ in _walk_urls(src.get("roots", {}).get("bookmark_bar", {}).get("children", [])))
        else:
            existing = set(u for _, u in _walk_urls(
                [c for r in roots.values() for c in r.get("children", [])]))
            seen = set()
            for key, node in src.get("roots", {}).items():
                if key not in ("bookmark_bar", "other"):
                    continue
                folder = roots.setdefault(key, {
                    "children": [], "date_added": now_us(), "date_last_used": "0",
                    "date_modified": now_us(), "guid": GUID_FOLDER[key],
                    "id": str(1 if key == "bookmark_bar" else 2),
                    "name": "书签栏" if key == "bookmark_bar" else "其他书签",
                    "type": "folder"})
                nid = _next_id(tgt, roots)
                for name_b, url_b in _walk_urls(node.get("children", [])):
                    if url_b in seen:
                        continue
                    seen.add(url_b)
                    if dedup and url_b in existing:
                        skipped += 1
                        continue
                    folder.setdefault("children", []).append(_new_bookmark(name_b, url_b, nid))
                    nid += 1
                    added += 1
        backup_file(bookmarks_path(n))
        save_json(bookmarks_path(n), tgt)
        out["profiles"][n] = {"added": added, "skipped": skipped, "removed": removed}
    return out


ZOOM_LEVELS = {"80%": -1.2161, "90%": -0.5778, "100%": 0.0, "110%": 0.5227, "125%": 1.2227}

# 默认搜索引擎通过 Chrome 策略（注册表）设置，可靠生效且不依赖 MAC 签名
SEARCH_POLICIES = {
    "Google": ("Google", "google.com", "https://www.google.com/search?q={searchTerms}"),
    "Bing": ("Bing", "bing.com", "https://www.bing.com/search?q={searchTerms}"),
    "百度": ("百度", "baidu.com", "https://www.baidu.com/s?wd={searchTerms}"),
    "DuckDuckGo": ("DuckDuckGo", "duckduckgo.com", "https://duckduckgo.com/?q={searchTerms}"),
}


def set_default_search_policy(engine):
    base = r"Software\Policies\Google\Chrome\DefaultSearchProvider"
    if not engine or engine not in SEARCH_POLICIES:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, base)
        except OSError:
            pass
        return {"search_engine": "cleared"}
    name, kw, url = SEARCH_POLICIES[engine]
    k = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(k, "DefaultSearchProviderEnabled", 0, winreg.REG_DWORD, 1)
    winreg.SetValueEx(k, "DefaultSearchProviderName", 0, winreg.REG_SZ, name)
    winreg.SetValueEx(k, "DefaultSearchProviderKeyword", 0, winreg.REG_SZ, kw)
    winreg.SetValueEx(k, "DefaultSearchProviderSearchURL", 0, winreg.REG_SZ, url)
    winreg.CloseKey(k)
    return {"search_engine": engine}


def apply_appearance(names, payload):
    out = {"backup": backup_profiles(names), "profiles": {}}
    search_result = None
    if payload.get("search_engine"):
        search_result = set_default_search_policy(payload["search_engine"])
    for n in names:
        def upd(p):
            zoom = payload.get("zoom")
            if zoom and zoom in ZOOM_LEVELS:
                p.setdefault("webkit", {}).setdefault("webprefs", {})[
                    "default_zoom_level"] = ZOOM_LEVELS[zoom]
            dd = payload.get("download_dir")
            if dd:
                p.setdefault("download", {})["default_directory"] = dd
            if "prompt_download" in payload:
                p.setdefault("download", {})["prompt_for_download"] = bool(payload["prompt_download"])
            if "dnt" in payload:
                p["enable_do_not_track"] = bool(payload["dnt"])
            if "block_3p" in payload:
                p.setdefault("profile", {})["cookie_controls_mode"] = 2 if payload["block_3p"] else 0
            if "clear_on_exit" in payload:
                p.setdefault("browser", {})["clear_lso_data_enabled"] = bool(payload["clear_on_exit"])
        _write_prefs(n, upd)
        out["profiles"][n] = {"done": True}
    if search_result:
        out["search_engine"] = search_result
    return out


def apply_bulk_rename(names, payload):
    find = payload.get("find") or ""
    replace = payload.get("replace") or ""
    suffix = payload.get("suffix") or ""
    out = {"backup": backup_profiles(names), "renamed": []}
    ls = read_local_state()
    cache = ls.setdefault("profile", {}).setdefault("info_cache", {})
    for n in names:
        if n not in cache:
            continue
        old = cache[n].get("name", n)
        new = old
        if find:
            new = new.replace(find, replace)
        new += suffix
        if new and new != old:
            cache[n]["name"] = new
            cache[n]["shortcut_name"] = new
            cache[n]["is_using_default_name"] = False
            out["renamed"].append({"profile": n, "old": old, "new": new})
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    return out


def api_backup_all(names):
    b = backup_profiles(names)
    log_history({"id": b["id"], "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
                 "action": "手动备份全部资料（%d 个）" % len(names), "profiles": names,
                 "size": b["size"], "result": "成功"})
    return b


def ensure_chrome_closed(force=False):
    """有窗口打开或存在后台进程 → 默认阻止，允许用户强制继续（对齐原生 Chrome 的体验）。"""
    st = get_running_profiles(force=force)
    if st.get("__chrome_running__") and not force:
        raise ValueError(
            "Chrome 正在运行（有窗口打开）：直接写入会被 Chrome 退出时覆盖，"
            "删除的资料也可能被恢复。可先关闭 Chrome，或选择「强制继续」"
            "（新创建的资料需重启 Chrome 才显示）。")
    if st.get("__background__") and not force:
        raise ValueError(
            "检测到 Chrome 后台进程（当前没有打开窗口），直接修改可能被其覆盖。"
            "可先在任务管理器结束所有 chrome.exe，或选择「强制继续」。")


def api_apply(page, names, payload, force=False):
    ensure_chrome_closed(force=force)
    if page == "startup":
        result = apply_startup(names, payload)
        desc = "统一起始页（%s）" % (
            "网址组 %d 个" % len(payload.get("urls") or []) if payload.get("mode") == 5
            else "新标签页" if payload.get("mode") == 1 else "继续浏览")
    elif page == "extensions":
        items = [it for it in (payload.get("items") or []) if int(it.get("action", 4)) != 4]
        result = apply_extensions(names, items, pinned=payload.get("pinned"))
        n_act = len(items)
        desc = "同步扩展程序（%d 项）" % n_act
    elif page == "bookmarks":
        result = apply_bookmarks(names, payload)
        prof = next(iter(result["profiles"].values()), {})
        desc = "同步书签（+%d，跳过重复 %d）" % (prof.get("added", 0), prof.get("skipped", 0))
    elif page == "appearance":
        result = apply_appearance(names, payload)
        desc = "统一外观与隐私"
    elif page == "profiles":
        result = apply_bulk_rename(names, payload)
        desc = "批量改名（%d 个）" % len(result.get("renamed", []))
    else:
        raise ValueError("未知操作页：%s" % page)
    verify = verify_all(names)
    ok = all(v["bad"] == 0 for v in verify.values())
    entry = {"id": result["backup"]["id"], "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
             "action": desc, "profiles": names, "size": result["backup"]["size"],
             "result": "成功" if ok else "部分完成"}
    log_history(entry)
    result["history"] = entry
    result["verify"] = verify
    return result


# ---- 资料级操作 ----

def api_rename(profile_name, new_name, force=False):
    ensure_chrome_closed(force=force)
    ls = read_local_state()
    cache = ls.setdefault("profile", {}).setdefault("info_cache", {})
    if profile_name not in cache:
        raise ValueError("资料不存在：%s" % profile_name)
    cache[profile_name]["name"] = new_name
    cache[profile_name]["shortcut_name"] = new_name
    cache[profile_name]["is_using_default_name"] = False
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    return {"renamed": profile_name, "new": new_name}


def hex_to_chrome_color(hx):
    hx = (hx or "").lstrip("#")
    r, g, b = int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
    c = 0xFF000000 | (r << 16) | (g << 8) | b
    return c if c < 2 ** 31 else c - 2 ** 32


def api_set_color(profile_name, color_hex, force=False):
    ensure_chrome_closed(force=force)
    ls = read_local_state()
    cache = ls.setdefault("profile", {}).setdefault("info_cache", {})
    if profile_name not in cache:
        raise ValueError("资料不存在：%s" % profile_name)
    v = hex_to_chrome_color(color_hex)
    for key in ("profile_color_seed", "profile_highlight_color",
                "default_avatar_fill_color", "default_avatar_stroke_color"):
        cache[profile_name][key] = v
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    return {"colored": profile_name, "color": v}


def api_copy_profile(src, new_display, force=False):
    ensure_chrome_closed(force=force)
    existing = set(p["name"] for p in list_profiles())
    nums = [int(m.group(1)) for m in (re.match(r"Profile (\d+)$", n) for n in existing) if m]
    nxt = (max(nums) if nums else 0) + 1
    while os.path.exists(profile_dir("Profile %d" % nxt)):
        nxt += 1
    name = "Profile %d" % nxt
    create_profile(name, new_display or (src + " 副本"))
    for f in PROF_FILES:
        s = os.path.join(profile_dir(src), f)
        if os.path.exists(s):
            shutil.copy2(s, os.path.join(profile_dir(name), f))
    return {"copied": src, "new": name, "display": new_display}


def api_delete_profile(name, force=False):
    ensure_chrome_closed(force=force)
    ls = read_local_state()
    cache = ls.get("profile", {}).get("info_cache", {})
    order = ls.get("profile", {}).get("profiles_order", [])
    if name in cache:
        del cache[name]
    if name in order:
        order.remove(name)
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    d = profile_dir(name)
    removed = False
    if os.path.isdir(d):
        try:
            shutil.rmtree(d)
            removed = True
        except OSError as e:
            raise ValueError(
                "「%s」的目录正被占用（Chrome 可能开着该资料），请关闭对应 Chrome 窗口后重试。"
                "注册信息已删除，残留目录可稍后手动清理：%s" % (name, d))
    return {"deleted": name, "dir_removed": removed}


def api_open_profile(name):
    exe = find_chrome_exe()
    if not exe:
        raise ValueError("未找到 chrome.exe")
    subprocess.Popen([exe, "--profile-directory=%s" % name])
    return {"opened": name}


def api_open_guest():
    """以 Chrome 访客模式打开一个独立窗口。"""
    exe = find_chrome_exe()
    if not exe:
        raise ValueError("未找到 chrome.exe")
    subprocess.Popen([exe, "--guest"])
    return {"opened": "guest"}


def api_kill_chrome():
    """强制结束所有 chrome.exe 进程（含后台进程）。"""
    subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force"],
        capture_output=True, text=True, timeout=30,
        creationflags=SUBPROCESS_FLAGS)
    time.sleep(1.0)
    running = get_running_profiles(force=True)
    return {"killed": True,
            "remaining": running.get("__windows__", 0),
            "background_left": running.get("__background__", False)}


TEMPLATE_CONFIG = os.path.join(TEMPLATE_DIR, "config.json")


def api_save_template(config):
    """保存装机模板：起始页 / 扩展清单 / 书签来源 / 外观隐私。"""
    ensure_dir(TEMPLATE_DIR)
    save_json(TEMPLATE_CONFIG, config)
    return {"saved": TEMPLATE_CONFIG}


def load_template_config():
    return load_json(TEMPLATE_CONFIG, None)


def _apply_template_to(created_dirs, template_cfg):
    """把装机模板内容应用到刚创建的资料。"""
    for n in created_dirs:
        if template_cfg.get("startup"):
            try:
                apply_startup([n], template_cfg["startup"])
            except Exception:
                pass
        if template_cfg.get("extensions"):
            ext_cfg = template_cfg["extensions"]
            try:
                apply_extensions([n], ext_cfg.get("items") or [], pinned=ext_cfg.get("pinned"))
            except Exception:
                pass
        if template_cfg.get("bookmarks"):
            try:
                apply_bookmarks([n], template_cfg["bookmarks"])
            except Exception:
                pass
        if template_cfg.get("appearance"):
            try:
                apply_appearance([n], template_cfg["appearance"])
            except Exception:
                pass


def api_close_profile(name):
    """关闭指定资料的 Chrome 窗口（按命令行参数匹配进程）。"""
    flag = '--profile-directory=%s' % name
    if name == "Default":
        ps = ("Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
              "Where-Object { $_.CommandLine -notmatch '--profile-directory' } | "
              "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    else:
        pat = flag.replace('"', '')
        ps = ("Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
              "Where-Object { $_.CommandLine -match [regex]::Escape('--profile-directory=\"%s\"') "
              "-or $_.CommandLine -match [regex]::Escape('%s') } | "
              "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" % (name, pat))
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                       capture_output=True, text=True, timeout=25,
                       creationflags=SUBPROCESS_FLAGS)
    return {"closed": name, "output": (r.stderr or "")[:200]}


def api_set_avatar(profile_name, avatar_index):
    """设置为 Chrome 内置头像（IDR_PROFILE_AVATAR_N）。"""
    ls = read_local_state()
    cache = ls.setdefault("profile", {}).setdefault("info_cache", {})
    if profile_name not in cache:
        raise ValueError("资料不存在：%s" % profile_name)
    cache[profile_name]["avatar_icon"] = "chrome://theme/IDR_PROFILE_AVATAR_%d" % int(avatar_index)
    cache[profile_name]["is_using_default_avatar"] = False
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    return {"avatar_set": profile_name, "index": int(avatar_index)}


# ---- Chrome 原生头像提取（resources.pak → PNG） ----

AVATAR_CACHE = {"ok": None, "images": {}}
_AVATAR_LOCK = threading.Lock()
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _parse_pak(data):
    import struct
    entries = {}
    rc, ac = struct.unpack_from("<HH", data, 8)
    pos = 12
    for _ in range(rc):
        eid, o = struct.unpack_from("<HI", data, pos)
        pos += 6
        entries[eid] = o
    return entries


def _best_square_run(data):
    """找出 pak 中最长的「连续 ID + 相同尺寸正方形图片」段（即原生头像库）。"""
    import struct
    import bisect
    entries = _parse_pak(data)
    offs = sorted(set(entries.values()) | {len(data)})

    def end_of(o):
        return offs[bisect.bisect_right(offs, o)]

    cands = []
    for eid, o in entries.items():
        head = data[o:o + 12]
        if head[:8] == PNG_SIG:
            w, h = struct.unpack_from(">II", data, o + 16)
        elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            if head[16:20] == b"VP8X":
                w = int.from_bytes(data[o + 24:o + 27], "little") + 1
                h = int.from_bytes(data[o + 27:o + 30], "little") + 1
            elif head[16:20] == b"VP8L":
                b4 = int.from_bytes(data[o + 21:o + 25], "little")
                w = (b4 & 0x3FFF) + 1
                h = ((b4 >> 14) & 0x3FFF) + 1
            else:
                continue
        else:
            continue
        if w == h and 48 <= w <= 512:
            cands.append((eid, o, end_of(o), w))
    cands.sort()
    best = []
    run = []
    for c in cands:
        if run and c[0] == run[-1][0] + 1 and c[3] == run[-1][3]:
            run.append(c)
        else:
            run = [c]
        if len(run) > len(best):
            best = list(run)
    return best


def _extract_avatars():
    """从 Chrome 的 pak 中定位原生头像图片段：index k → pak ID(段起点+k)。
    加锁避免并发请求重复解析 27MB 的 pak，同时保证缓存读写原子。"""
    if AVATAR_CACHE["ok"] is not None:
        return
    with _AVATAR_LOCK:
        if AVATAR_CACHE["ok"] is not None:
            return
        _extract_avatars_locked()


def _extract_avatars_locked():
    try:
        exe = find_chrome_exe()
        base = os.path.dirname(exe)
        paks = []
        cand0 = os.path.join(base, "resources.pak")
        if os.path.isfile(cand0):
            paks.append(cand0)
        for d in sorted(os.listdir(base), reverse=True):
            sub = os.path.join(base, d)
            if os.path.isdir(sub):
                for name in ("chrome_200_percent.pak", "chrome_100_percent.pak", "resources.pak"):
                    cand = os.path.join(sub, name)
                    if os.path.isfile(cand):
                        paks.append(cand)
        best_result = {}
        for pak in paks:
            try:
                with open(pak, "rb") as f:
                    pak_data = f.read()
                run = _best_square_run(pak_data)
                if len(run) > len(best_result):
                    start = run[0][0]
                    best_result = {eid - start: pak_data[o:e]
                                   for eid, o, e, _w in run}
            except Exception:
                continue
        if len(best_result) >= 10:
            AVATAR_CACHE["images"] = best_result
            AVATAR_CACHE["ok"] = True
        else:
            AVATAR_CACHE["ok"] = False
    except Exception:
        AVATAR_CACHE["ok"] = False


def api_create_shortcut(name, display):
    exe = find_chrome_exe()
    if not exe:
        raise ValueError("未找到 chrome.exe")
    desktop = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
    lnk = os.path.join(desktop, "%s.lnk" % (display or name).replace('"', ""))
    ps = ("$s=(New-Object -COM WScript.Shell).CreateShortcut('%s');"
          "$s.TargetPath='%s';$s.Arguments='--profile-directory=\"%s\"';$s.Save()" %
          (lnk.replace("'", "''"), exe, name))
    subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                   capture_output=True, text=True, timeout=20,
                   creationflags=SUBPROCESS_FLAGS)
    return {"shortcut": lnk}


def api_create_batch(payload, force=False):
    ensure_chrome_closed(force=force)
    prefix = (payload.get("prefix") or "Profile").strip()
    start = int(payload.get("start", 1))
    count = max(1, min(30, int(payload.get("count", 1))))
    template = payload.get("template", "blank")   # blank / clone / mytpl
    avatar_mode = payload.get("avatar_mode", "rotate")
    existing = set(p["name"] for p in list_profiles())
    nums = [int(m.group(1)) for m in (re.match(r"Profile (\d+)$", n) for n in existing) if m]
    nxt = (max(nums) if nums else 0) + 1
    avatar_pool = [26, 27, 28, 29, 30, 31]
    created = []
    for i in range(count):
        display = "%s%d" % (prefix, start + i)
        name = "Profile %d" % nxt
        while name in existing or os.path.exists(profile_dir(name)):
            nxt += 1
            name = "Profile %d" % nxt
        if avatar_mode == "random":
            av = _random.randint(26, 43)
        elif avatar_mode == "uniform":
            av = 26
        else:
            av = avatar_pool[(start + i) % len(avatar_pool)]
        info = create_profile(name, display, avatar=av)
        if template in ("clone", "mytpl"):
            if template == "clone":
                src_dir = profile_dir("Default")
                for f in PROF_FILES:
                    s = os.path.join(src_dir, f)
                    if os.path.exists(s):
                        shutil.copy2(s, os.path.join(profile_dir(name), f))
            else:
                # 我的装机模板：应用保存的起始页 / 扩展清单 / 书签 / 外观配置
                cfg = load_template_config()
                if cfg:
                    _apply_template_to([name], cfg)
                    info["_template_applied"] = True
        created.append({"dir": name, "display": display})
        existing.add(name)
        nxt += 1
    # 主题色随头像匹配：为新资料写入与内置头像对应的主色
    if payload.get("color_match"):
        palette = [hex_to_chrome_color(c) for c in
                   ["#1a73e8", "#0f9d8f", "#e8710a", "#d93025",
                    "#8430ce", "#e52592", "#f9ab00", "#00796b"]]
        ls = read_local_state()
        cache = ls.setdefault("profile", {}).setdefault("info_cache", {})
        for i, c in enumerate(created):
            if c["dir"] in cache:
                v = palette[(start + i) % len(palette)]
                for key in ("profile_color_seed", "profile_highlight_color",
                            "default_avatar_fill_color", "default_avatar_stroke_color"):
                    cache[c["dir"]][key] = v
        save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    # 创建桌面快捷方式
    if payload.get("make_shortcuts"):
        for c in created:
            try:
                api_create_shortcut(c["dir"], c["display"])
            except Exception:
                pass
        created = [dict(c, shortcut=True) for c in created]
    log_history({"id": "-", "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
                 "action": "批量创建资料（%d 个：%s…）" % (count, created[0]["display"] if created else ""),
                 "profiles": [c["dir"] for c in created], "size": 0, "result": "成功"})
    applied = bool(load_template_config()) if template == "mytpl" else (template == "clone")
    return {"created": created, "template_applied": applied,
            "note": "若 Chrome 正在运行，请重启后才能看到新资料"}


def api_get_startup(profile_name):
    sp = load_json(secure_prefs_path(profile_name), {})
    p = load_json(prefs_path(profile_name), {})
    session = sp.get("session", {})
    return {"restore_on_startup": session.get("restore_on_startup", 1),
            "urls": session.get("startup_urls", []),
            "homepage": sp.get("homepage"),
            "show_bookmarks": p.get("bookmark_bar", {}).get("show_on_all_tabs", False),
            "show_shortcuts": p.get("ntp", {}).get("shortcut_visibility", 1) == 1}


def api_extensions_of(profile_name):
    sp = load_json(secure_prefs_path(profile_name), {})
    out = []
    for eid, entry in sp.get("extensions", {}).get("settings", {}).items():
        out.append({"id": eid,
                    "name": (entry.get("manifest", {}) or {}).get("name", eid[:8]),
                    "state": entry.get("state"),
                    "from_webstore": bool(entry.get("from_webstore")),
                    "path": entry.get("path", ""),
                    "location": entry.get("location")})
    return out


def api_bookmark_stats(source_profile):
    bm = load_json(bookmarks_path(source_profile), {"roots": {}})
    bar = bm.get("roots", {}).get("bookmark_bar", {})
    other = bm.get("roots", {}).get("other", {})
    tree = [{"name": bar.get("name", "书签栏"), "count": _count(bar.get("children", [])),
             "children": [{"name": c.get("name"), "count": _count(c.get("children", []))}
                          for c in bar.get("children", []) if c.get("type") == "folder"]},
            {"name": other.get("name", "其他书签"), "count": _count(other.get("children", [])),
             "children": []}]
    total = _count(bar.get("children", [])) + _count(other.get("children", []))
    return {"tree": tree, "total": total}


def api_bookmark_diff(source_profile, mode, names, dedup=True):
    src = load_json(bookmarks_path(source_profile), {"roots": {}})
    src_urls = list(dict.fromkeys(u for _, u in
        _walk_urls([c for r in src.get("roots", {}).values() for c in r.get("children", [])])))
    if not names:
        return {"add": len(src_urls), "del": 0, "skip": 0}
    tgt = load_json(bookmarks_path(names[0]), {"roots": {}})
    tgt_urls = set(u for _, u in
        _walk_urls([c for r in tgt.get("roots", {}).values() for c in r.get("children", [])]))
    if mode == "overwrite":
        return {"add": len(src_urls), "del": len(tgt_urls), "skip": 0}
    add = sum(1 for u in src_urls if u not in tgt_urls)
    skip = len(src_urls) - add
    return {"add": add, "del": 0, "skip": skip}


def api_export_config():
    st = api_state()
    cfg = {"version": 1, "exported_at": datetime.now().isoformat(),
           "profiles": st["profiles"],
           "startup": api_get_startup("Default"),
           "extensions": api_extensions_of("Default")}
    return cfg


def api_show_on_startup(value):
    ensure_chrome_closed()
    ls = read_local_state()
    ls.setdefault("profile", {})["picker_availability_on_startup"] = bool(value)
    save_json(os.path.join(USER_DATA_DIR, "Local State"), ls)
    return {"show_on_startup": bool(value)}


# ---- HTTP 服务 ----

def serve_main(port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, "application/json; charset=utf-8",
                       json.dumps(obj, ensure_ascii=False).encode("utf-8"))

        def do_GET(self):
            path = self.path.split("?")[0]
            qs = {}
            for kv in self.path.split("?")[1].split("&") if "?" in self.path else []:
                k, _, v = kv.partition("=")
                qs[k] = v
            try:
                if path == "/api/state":
                    self._json(200, api_state(force=qs.get("force") == "1"))
                elif path == "/api/history":
                    self._json(200, {"history": get_history()})
                elif path == "/api/export":
                    cfg = api_export_config()
                    self._send(200, "application/json; charset=utf-8",
                               json.dumps(cfg, ensure_ascii=False, indent=2).encode("utf-8"))
                elif path == "/api/startup":
                    self._json(200, api_get_startup(qs.get("profile", "Default")))
                elif path == "/api/extensions":
                    self._json(200, {"extensions": api_extensions_of(qs.get("profile", "Default"))})
                elif path == "/api/bookmarks/stats":
                    self._json(200, api_bookmark_stats(qs.get("source", "Default")))
                elif path == "/api/bookmarks/diff":
                    self._json(200, api_bookmark_diff(
                        qs.get("source", "Default"), qs.get("mode", "merge"),
                        [x for x in qs.get("profiles", "").split("|") if x]))
                elif path == "/api/avatars":
                    _extract_avatars()
                    imgs = AVATAR_CACHE["images"]
                    self._json(200, {"ok": AVATAR_CACHE["ok"],
                                     "count": len(imgs),
                                     "indices": sorted(imgs.keys())})
                elif path.startswith("/api/avatar/") and path.endswith(".png"):
                    _extract_avatars()
                    try:
                        k = int(path[len("/api/avatar/"):-len(".png")])
                    except ValueError:
                        k = -1
                    img = AVATAR_CACHE["images"].get(k)
                    if img:
                        self._send(200, "image/png", img)
                    else:
                        self._json(404, {"error": "no such avatar"})
                elif path in ("/", "/index.html"):
                    with open(os.path.join(UI_DIR, "index.html"), "rb") as f:
                        self._send(200, "text/html; charset=utf-8", f.read())
                else:
                    fp = os.path.normpath(os.path.join(UI_DIR, path.lstrip("/")))
                    if fp.startswith(UI_DIR) and os.path.isfile(fp):
                        with open(fp, "rb") as f:
                            self._send(200, "application/octet-stream", f.read())
                    else:
                        self._json(404, {"error": "not found"})
            except Exception as e:
                self._json(500, {"error": str(e)})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                body = {}
            try:
                p = self.path
                if p == "/api/apply":
                    names = body.get("profiles") or []
                    if not names:
                        raise ValueError("未选择任何资料")
                    self._json(200, api_apply(body.get("page"), names,
                                              body.get("payload") or {},
                                              force=bool(body.get("force"))))
                elif p == "/api/profiles/create":
                    self._json(200, api_create_batch(body, force=bool(body.get("force"))))
                elif p == "/api/profiles/rename":
                    self._json(200, api_rename(body["profile"], body["new_name"],
                                               force=bool(body.get("force"))))
                elif p == "/api/profiles/set-color":
                    self._json(200, api_set_color(body["profile"], body["color"],
                                                  force=bool(body.get("force"))))
                elif p == "/api/profiles/copy":
                    self._json(200, api_copy_profile(body["profile"], body.get("display"),
                                                     force=bool(body.get("force"))))
                elif p == "/api/profiles/delete":
                    self._json(200, api_delete_profile(body["profile"],
                                                       force=bool(body.get("force"))))
                elif p == "/api/profiles/open":
                    self._json(200, api_open_profile(body["profile"]))
                elif p == "/api/profiles/guest":
                    self._json(200, api_open_guest())
                elif p == "/api/chrome/kill":
                    self._json(200, api_kill_chrome())
                elif p == "/api/template/save":
                    self._json(200, api_save_template(body))
                elif p == "/api/profiles/close":
                    self._json(200, api_close_profile(body["profile"]))
                elif p == "/api/profiles/set-avatar":
                    self._json(200, api_set_avatar(body["profile"], body["avatar_index"]))
                elif p == "/api/profiles/shortcut":
                    self._json(200, api_create_shortcut(body["profile"], body.get("display")))
                elif p == "/api/profiles/backup":
                    names = body.get("profiles") or [x["name"] for x in api_state()["profiles"]]
                    self._json(200, api_backup_all(names))
                elif p == "/api/rollback":
                    self._json(200, rollback_backup(body["id"]))
                elif p == "/api/settings/show-on-startup":
                    self._json(200, api_show_on_startup(body.get("value")))
                else:
                    self._json(404, {"error": "not found"})
            except Exception as e:
                self._json(500, {"error": str(e)})

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("127.0.0.1", port), Handler) as httpd:
        print("Chrome 资料管理器已启动：http://127.0.0.1:%d" % port)
        print("按 Ctrl+C 停止服务")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n已停止")


if __name__ == "__main__":
    main()
