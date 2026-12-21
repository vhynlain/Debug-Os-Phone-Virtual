#!/usr/bin/env python3
"""Probe satu ROM (API+ABI): tag AOSP, kernel, kebutuhan build, image resmi Google."""
import fnmatch, json, os, re, shutil

def lines(f):
    try: return open(f).read().splitlines()
    except Exception: return []

def ver(t): return tuple(int(x) for x in re.findall(r"\d+", t))

def refs(f, kind):
    out = []
    for l in lines(f):
        if "\t" in l and kind in l:
            r = l.split("\t", 1)[1].strip()
            if r.endswith("^{}"): continue
            out.append(r.split(kind, 1)[1])
    return out

def pick_image(images, api, abi):
    order = {"default": 0, "google_apis": 1, "google_apis_playstore": 2}
    m = [c for c in images if c["api"] == api and c["abi"] == abi]
    m.sort(key=lambda c: (order.get(c["tag"], 3), c["size"]))
    return m

def main():
    api = os.environ["API"]; abi = os.environ["ABI"]
    cfg = json.load(open("config/roms.json"))
    rom = next(r for r in cfg["roms"] if str(r["api"]) == api)
    globs = rom["aosp_tag_globs"]; b = rom["build"]
    print(f"## STEP 2: Android {rom['name']} (API {api}) / {abi} / {os.environ.get('BITS','?')}-bit")
    print("Dicari : tag source AOSP, kernel emulator, image resmi Google")
    print("Perlu  : katalog dari job plan + config/roms.json")
    match = lambda ts: sorted([t for t in ts if any(fnmatch.fnmatch(t, g) for g in globs)], key=ver)
    tags = match(refs("catalog/aosp/manifest-tags.txt", "refs/tags/"))
    qk = match(refs("catalog/aosp/qemu-kernel-tags.txt", "refs/tags/"))
    cf = match(refs("catalog/aosp/cuttlefish-tags.txt", "refs/tags/"))
    gold = refs("catalog/aosp/goldfish-heads.txt", "refs/heads/")
    com = [h for h in refs("catalog/aosp/common-heads.txt", "refs/heads/") if re.search(r"android1[0-9]-|goldfish|mainline", h)]
    vdev = refs("catalog/aosp/virtual-device-heads.txt", "refs/heads/")
    print(f"\n[tag manifest AOSP cocok: {len(tags)}] terbaru: {tags[-1] if tags else 'TIDAK ADA'}")
    print("  semua:", " ".join(tags) or "-")
    print(f"[prebuilts/qemu-kernel cocok: {len(qk)}]", " ".join(qk) or "TIDAK ADA")
    print(f"[device/google/cuttlefish cocok: {len(cf)}]", " ".join(cf[-5:]) or "TIDAK ADA")
    print(f"[kernel/goldfish branch: {len(gold)}]", " ".join(gold))
    print(f"[kernel/common branch relevan: {len(com)}]", " ".join(com[-12:]))
    print(f"[virtual-device branch: {len(vdev)}]", " ".join(vdev[-12:]))

    lunch = rom["lunch_guess"][abi]
    free = shutil.disk_usage("/").free / 2**30
    mnt = shutil.disk_usage("/mnt").free / 2**30 if os.path.exists("/mnt") else 0
    fits = max(free, mnt) >= b["disk_gb"]
    print(f"\n[kebutuhan build AOSP sendiri, perkiraan] {b['java']}, {b['python']}, {b['host']}, disk >= {b['disk_gb']} GB, RAM >= {b['ram_gb']} GB")
    print(f"  docker base: {b['docker_base']} | target lunch (dugaan): {lunch}")
    print(f"  disk runner ini: / {free:.0f} GB, /mnt {mnt:.0f} GB -> " +
          ("MUAT" if fits else "TIDAK MUAT: perlu self-hosted runner / VPS besar"))

    m = pick_image(json.load(open("catalog/catalog.json"))["images"], api, abi)
    print(f"\n[image resmi Google cocok: {len(m)}]")
    for c in m: print(f"  {c['tag']:<24} {c['size']//2**20:>5} MB  sha1={c['sha1']}  {c['url']}")
    if not m: print("  TIDAK ADA image resmi untuk kombinasi ini -> harus build AOSP sendiri")

    p = "results/result.json"; os.makedirs("results", exist_ok=True)
    d = json.load(open(p)) if os.path.exists(p) else {}
    d.update({"api": api, "abi": abi, "name": rom["name"], "bits": os.environ.get("BITS", ""),
              "aosp_tag": tags[-1] if tags else "-", "aosp_tag_count": len(tags),
              "qemu_kernel_tag": qk[-1] if qk else "-", "cuttlefish_tag": cf[-1] if cf else "-",
              "req_java": b["java"], "req_python": b["python"], "req_host": b["host"],
              "req_disk_gb": b["disk_gb"], "req_ram_gb": b["ram_gb"], "lunch_guess": lunch,
              "fits_runner": "ya" if fits else "tidak",
              "image_found": "ya" if m else "tidak", "image_count": len(m)})
    envf = os.environ.get("GITHUB_ENV")
    env = open(envf, "a") if envf else open(os.devnull, "w")
    if m:
        x = m[0]
        d.update({"image_tag": x["tag"], "image_url": x["url"], "image_mb": x["size"] // 2**20, "image_sha1": x["sha1"]})
        env.write(f"IMG_FOUND=1\nIMG_TAG={x['tag']}\nIMG_URL={x['url']}\nIMG_SHA={x['sha1']}\n")
    else:
        env.write("IMG_FOUND=0\n")
    env.close()
    json.dump(d, open(p, "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__":
    main()
