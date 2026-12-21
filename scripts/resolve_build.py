#!/usr/bin/env python3
"""Tentukan tag AOSP, target lunch, base Docker untuk satu build. Tulis ke GITHUB_ENV."""
import fnmatch, json, os, re, subprocess, sys

def ver(t): return tuple(int(x) for x in re.findall(r"\d+", t))

def main():
    api = os.environ["API"]; abi = os.environ["ABI"]; tag = os.environ.get("TAG", "").strip()
    cfg = json.load(open("config/roms.json"))
    rom = next((r for r in cfg["roms"] if str(r["api"]) == api), None)
    if not rom: sys.exit(f"API {api} tidak ada di config/roms.json")
    if abi not in rom["abis"]: sys.exit(f"ABI {abi} tidak diizinkan untuk API {api}. Boleh: {rom['abis']}")
    if not tag:
        out = subprocess.run(["git", "ls-remote", "--tags", "https://android.googlesource.com/platform/manifest"],
                             capture_output=True, text=True, check=True).stdout
        tags = [l.split("refs/tags/")[1] for l in out.splitlines() if "refs/tags/" in l and not l.endswith("^{}")]
        tags = sorted([t for t in tags if any(fnmatch.fnmatch(t, g) for g in rom["aosp_tag_globs"])], key=ver)
        if not tags: sys.exit("Tidak ada tag AOSP yang cocok")
        tag = tags[-1]
    b = rom["build"]
    env = {"AOSP_TAG": tag, "LUNCH": rom["lunch_guess"][abi], "DOCKER_BASE": b["docker_base"],
           "JDK_PKG": b["jdk_pkg"], "OUT_NAME": f"android-{rom['android']}-api{api}-{abi}-{tag}"}
    for k, v in env.items(): print(f"{k}={v}")
    f = os.environ.get("GITHUB_ENV")
    if f: open(f, "a").write("".join(f"{k}={v}\n" for k, v in env.items()))

if __name__ == "__main__":
    main()
