#!/usr/bin/env python3
"""Katalog SEMUA system-image resmi Google (format SDK repo baru dan lama)."""
import json, os, re, urllib.request, xml.etree.ElementTree as ET

B = "https://dl.google.com/android/repository/sys-img/"
SOURCES = [B + "android/sys-img2-4.xml", B + "android/sys-img2-3.xml", B + "android/sys-img2-2.xml", B + "android/sys-img2-1.xml",
           B + "android/sys-img.xml",
           B + "google_apis/sys-img2-4.xml", B + "google_apis/sys-img2-3.xml", B + "google_apis/sys-img2-1.xml", B + "google_apis/sys-img.xml",
           B + "google_apis_playstore/sys-img2-4.xml", B + "google_apis_playstore/sys-img2-3.xml"]

def _l(e): return e.tag.split('}')[-1]
def _find(e, n): return [c for c in e.iter() if _l(c) == n]
def _text(e, n):
    f = _find(e, n)
    return (f[0].text or "").strip() if f else ""

def parse_xml(data, base):
    """Kembalikan list image dari satu XML katalog."""
    root = ET.fromstring(data); out = []
    for e in root.iter():
        k = _l(e)
        if k == "remotePackage":
            m = re.match(r"system-images;android-([^;]+);([^;]+);([^;]+)$", e.get("path", ""))
            if not m: continue
            api, tag, abi = m.groups(); arc = _find(e, "complete") or _find(e, "archive")
        elif k == "system-image":
            api = _text(e, "api-level"); abi = _text(e, "abi")
            tg = _find(e, "tag")
            tag = _text(e, "tag-id") or (_text(tg[0], "id") if tg else "") or "default"
            arc = _find(e, "archive")
        else:
            continue
        if not arc: continue
        a = arc[0]; url = _text(a, "url")
        if not url: continue
        if not url.startswith("http"): url = base + url
        out.append({"api": str(api), "tag": tag, "abi": abi, "url": url,
                    "size": int(_text(a, "size") or 0), "sha1": _text(a, "checksum")})
    return out

def main():
    os.makedirs("catalog", exist_ok=True)
    print("## STEP: katalog image resmi Google")
    print("Dicari : semua system-image (api, tag, abi, url, ukuran, sha1)")
    imgs, seen, status = [], set(), []
    for u in SOURCES:
        try:
            data = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "rom-factory"}), timeout=90).read()
            found = parse_xml(data, u.rsplit("/", 1)[0] + "/"); n = 0
        except Exception as ex:
            print("GAGAL ", u, "->", ex); status.append({"url": u, "ok": False, "err": str(ex)}); continue
        for i in found:
            key = (i["api"], i["tag"], i["abi"], i["url"])
            if key in seen: continue
            seen.add(key); i["source"] = u; imgs.append(i); n += 1
        print("OK     ", u, "->", n, "image"); status.append({"url": u, "ok": True, "count": n})
    json.dump({"images": imgs, "sources": status}, open("catalog/catalog.json", "w"), indent=1)
    def ak(i):
        try: return (int(i["api"]), i["abi"], i["tag"])
        except ValueError: return (999, i["abi"], i["tag"])
    imgs.sort(key=ak)
    with open("catalog/catalog.md", "w") as f:
        f.write("| API | ABI | Tag | MB | SHA1 | URL |\n|---|---|---|---|---|---|\n")
        for i in imgs:
            f.write(f"| {i['api']} | {i['abi']} | {i['tag']} | {i['size']//2**20} | {i['sha1'][:10]} | {i['url']} |\n")
    print("TOTAL image di katalog:", len(imgs))

if __name__ == "__main__":
    main()
