#!/usr/bin/env python3
# Copyright (C) 2026 Pingkai. SPDX-License-Identifier: GPL-2.0-only
"""Verify default SDK install manifest, shipped license/notice files, and CPack TGZ.

Checks that:
- GPLv2-only PARSEC plugin is excluded from default binary distributions.
- COPYING.LIB, NOTICE, and THIRD-PARTY-NOTICES are installed in all components
  (SharedLibraries, ClientPlugins, Development) and match source files.
- COPYING.GPL2 and test artifacts are not installed into binary SDKs.
- Third-party attributions (PHP License 3.01, David M. Gay / Lucent, MariaDB
  Connector/C provenance) and Pingkai branding are present, with no unintended
  legacy vendor/branding regressions.
- SONAME libmariadb.so.3 (Linux) and libmariadb.pc compatibility are preserved.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True

LICENSE_FILES = ("COPYING.LIB", "NOTICE", "THIRD-PARTY-NOTICES")
LICENSE_SUBDIR = Path("share/pingkaidb-connector-c/licenses")


def run(command, *, env, cwd):
    result = subprocess.run([str(arg) for arg in command], env=env, cwd=cwd,
                            text=True, capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {Path(str(command[0])).name}\n"
            f"{result.stderr[:500]}"
        )
    return result.stdout.strip()


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    print(f"PASS {name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--cpack", default="cpack")
    parser.add_argument("--config", default="")
    args = parser.parse_args()

    source = args.source_dir.resolve(strict=True)
    build = args.build_dir.resolve(strict=True)

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH",
                "LIBRARY_PATH", "LD_PRELOAD", "DESTDIR"):
        env.pop(key, None)

    expected_files = {}
    for name in LICENSE_FILES:
        path = source / name
        check(f"source-{name}-exists", path.is_file())
        expected_files[name] = path.read_bytes()
    check("source-COPYING.GPL2-exists", (source / "COPYING.GPL2").is_file())

    readme_text = (source / "README").read_text(encoding="utf-8")
    notice_text = expected_files["NOTICE"].decode("utf-8")
    third_party_text = expected_files["THIRD-PARTY-NOTICES"].decode("utf-8")
    check("readme-branding", "PingkaiDB Connector/C" in readme_text and
          "Pingkai" in readme_text and "MariaDB Connector/C" in readme_text and
          "This product includes PHP software" in readme_text)
    check("notice-attributions",
          "PingkaiDB Connector/C" in notice_text and
          "MariaDB Connector/C" in notice_text and
          "This product includes PHP software" in notice_text and
          "The PHP Group" in notice_text and
          "Lucent Technologies" in notice_text)
    check("third-party-attributions",
          "PHP License 3.01" in third_party_text and
          "This product includes PHP software" in third_party_text and
          "David M. Gay" in third_party_text and
          "Lucent Technologies" in third_party_text and
          "ma_dtoa.c" in third_party_text and
          "parsec.c" in third_party_text)
    check("no-pingcap-in-branding-docs",
          all("PingCAP" not in text for text in (readme_text, notice_text, third_party_text)))

    nm = shutil.which("nm")
    readelf = shutil.which("readelf")

    with tempfile.TemporaryDirectory(prefix="pingkaidb-package-license-") as temporary:
        work = Path(temporary)
        for component in (None, "SharedLibraries", "ClientPlugins", "Development"):
            label = component or "all"
            prefix = work / label
            command = [args.cmake, "--install", build, "--prefix", prefix]
            if args.config:
                command += ["--config", args.config]
            if component:
                command += ["--component", component]
            run(command, env=env, cwd=work)

            installed = [p for p in prefix.rglob("*") if p.is_file() or p.is_symlink()]
            check(f"{label}-files-installed", bool(installed))
            check(f"{label}-no-parsec-module",
                  not any(p.stem.lower() == "parsec" for p in installed))
            check(f"{label}-no-gpl2-in-sdk",
                  not any(p.name == "COPYING.GPL2" for p in installed))
            check(f"{label}-no-test-artifacts",
                  not any(p.name in ("libcctap.a", "libmytap.a", "basic-t", "basic-t.exe")
                          for p in installed))

            for name, content in expected_files.items():
                lic = prefix / LICENSE_SUBDIR / name
                check(f"{label}-{name}", lic.is_file() and lic.read_bytes() == content)

            if component in (None, "Development"):
                if nm and os.name == "posix":
                    archives = [p for p in installed if p.suffix == ".a" and not p.is_symlink()]
                    check(f"{label}-static-library-installed", bool(archives))
                    for archive in archives:
                        symbols = run([nm, archive], env=env, cwd=work)
                        check(f"{label}-{archive.name}-no-parsec",
                              "parsec_client_plugin" not in symbols and
                              "parsec.c.o:" not in symbols)

                pc_files = [p for p in installed if p.name == "libmariadb.pc"]
                if os.name == "posix":
                    check(f"{label}-pkgconfig-installed", len(pc_files) == 1)
                    pc_text = pc_files[0].read_text(encoding="utf-8")
                    check(f"{label}-pkgconfig-identity",
                          "Name: libmariadb" in pc_text and
                          "PingkaiDB Connector/C" in pc_text and
                          "-lmariadb" in pc_text)

            if component in (None, "SharedLibraries") and sys.platform.startswith("linux") and readelf:
                so_files = [p for p in installed if p.name == "libmariadb.so.3"]
                check(f"{label}-soname-file-exists", len(so_files) == 1)
                dynamic_info = run([readelf, "-d", so_files[0]], env=env, cwd=work)
                check(f"{label}-soname-preserved", "[libmariadb.so.3]" in dynamic_info)

        # Verify CPack TGZ packaging on POSIX when CPackConfig.cmake is present.
        cpack_config = build / "CPackConfig.cmake"
        if os.name == "posix" and cpack_config.is_file() and shutil.which(args.cpack):
            package_dir = work / "packages"
            run([args.cpack, "--config", cpack_config, "-G", "TGZ", "-B", package_dir],
                env=env, cwd=work)
            packages = list(package_dir.glob("*.tar.gz"))
            check("tgz-produced", len(packages) == 1)
            check("tgz-package-name", packages[0].name.startswith("pingkaidb-connector-c-"))
            with tarfile.open(packages[0]) as archive:
                members = [m for m in archive.getmembers() if m.isfile() or m.issym()]
                check("tgz-no-parsec-module",
                      not any(Path(m.name).stem.lower() == "parsec" for m in members))
                check("tgz-no-gpl2-in-sdk",
                      not any(Path(m.name).name == "COPYING.GPL2" for m in members))
                for name, content in expected_files.items():
                    suffix = (LICENSE_SUBDIR / name).as_posix()
                    matches = [m for m in members
                               if m.name == suffix or m.name.endswith("/" + suffix)]
                    check(f"tgz-{name}",
                          len(matches) == 1 and archive.extractfile(matches[0]).read() == content)

    return 0


if __name__ == "__main__":
    sys.exit(main())
