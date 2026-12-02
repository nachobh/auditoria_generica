#!/usr/bin/env python3
"""Comprobación local, no destructiva, de Java4Shell (CVE-2026-114938).

No envía peticiones a servicios ni ejecuta payloads de corrupción de memoria.
Detecta runtimes instalados/en uso, CPU e intrínseca Base64; opcionalmente
señala referencias a Base64 y versiones declaradas en un árbol de proyecto.
"""
import argparse
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

CVE = "CVE-2026-114938"
FEATURES = {"avx512f", "avx512bw", "avx512vbmi", "bmi2"}
FIXED = {
    17: (0, 21, 1),
    21: (0, 13, 1),
    25: (0, 5, 1),
    27: (0, 1, 1),
}
DEBIAN_FIXED = {
    "openjdk-21-jre-headless": "21.0.13.1+2-1~deb13u1",
    "openjdk-25-jdk": "25.0.5.1+2-1~deb13u1",
    "openjdk-25-jdk-headless": "25.0.5.1+2-1~deb13u1",
    "openjdk-25-jre": "25.0.5.1+2-1~deb13u1",
    "openjdk-25-jre-headless": "25.0.5.1+2-1~deb13u1",
}
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "target", "build",
               "dist", ".gradle", "vendor"}
PROJECT_SUFFIXES = {".java", ".xml", ".gradle", ".kts", ".properties", ".yml",
                    ".yaml", ".toml", ".json", ".sh", ".dockerfile"}


def run(args, timeout=8):
    try:
        return subprocess.run(args, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout,
                              check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def version_of(binary):
    return run([str(binary), "-version"])


def parse_version(output):
    m = re.search(r'(?:openjdk|java) version "([^\"]+)"', output, re.I)
    if not m:
        m = re.search(r'openjdk\s+(\d+(?:\.\d+){1,3})', output, re.I)
    if not m:
        return None, None
    raw = m.group(1)
    if raw.startswith("1.8."):
        u = re.search(r"1\.8\.0_(\d+)", raw)
        return 8, (int(u.group(1)),) if u else None
    bits = re.match(r"(\d+(?:\.\d+){1,3})", raw)
    if not bits:
        return None, None
    nums = tuple(int(x) for x in bits.group(1).split("."))
    return nums[0], nums[1:]


def version_verdict(output):
    major, rest = parse_version(output)
    if major not in FIXED or rest is None:
        if major == 8:
            return "REVISAR_VENDOR", "solo Oracle Java 8 performance builds 8u511 están identificadas como afectadas"
        return "NO_EVALUADO", "rama/version no incluida en la matriz de este comprobador"
    padded = (rest + (0, 0, 0))[:3]
    return ("AFECTADA" if padded < FIXED[major] else "PARCHEADA",
            f"rama {major}; mínimo corregido {major}.{'.'.join(map(str, FIXED[major]))}")


def dpkg_owner(binary):
    for candidate in (str(binary), os.path.realpath(binary)):
        out = run(["dpkg-query", "-S", candidate]).strip().splitlines()
        if out:
            m = re.match(r"([^:]+)(?::[^:]+)?:\s", out[0])
            if m:
                pkg = m.group(1).split(":", 1)[0]
                ver = run(["dpkg-query", "-W", "-f=${Version}", pkg]).strip()
                return pkg, ver
    return None, None


def assess_binary(binary, label="JVM"):
    output = version_of(binary)
    if not output:
        return False
    verdict, detail = version_verdict(output)
    pkg, pkgver = dpkg_owner(binary)
    # Debian 13 publica backports: java -version mantiene upstream 25.0.5,
    # así que evaluar la versión del paquete evita falsos positivos.
    if pkg in DEBIAN_FIXED and pkgver and shutil.which("dpkg"):
        cmp = subprocess.run(["dpkg", "--compare-versions", pkgver, "ge",
                              DEBIAN_FIXED[pkg]]).returncode == 0
        verdict = "PARCHEADA" if cmp else "AFECTADA"
        detail = f"paquete Debian {pkg} {pkgver}; fix {DEBIAN_FIXED[pkg]}"
    print(f"[{verdict}] {label}: {binary} — {detail}")
    print("       " + output.strip().replace("\n", " | "))
    if pkg:
        print(f"       paquete: {pkg} {pkgver}")
    return True


def installed_jvms():
    found = set()
    java = shutil.which("java")
    if java:
        found.add(os.path.realpath(java))
    for root in (Path("/usr/lib/jvm"), Path("/usr/java"), Path("/opt/java"),
                 Path("/opt/jdk"), Path("/usr/local/lib/jvm"),
                 Path.home() / ".sdkman/candidates/java",
                 Path.home() / ".local/share/mise/installs/java"):
        if not root.is_dir():
            continue
        try:
            for p in root.glob("**/bin/java"):
                if p.is_file() and os.access(p, os.X_OK):
                    found.add(os.path.realpath(p))
        except OSError:
            pass
    return sorted(found)


def cpu_features():
    flags = set()
    try:
        for line in Path("/proc/cpuinfo").read_text(errors="ignore").splitlines():
            if line.lower().startswith(("flags", "features")) and ":" in line:
                flags.update(line.split(":", 1)[1].split())
                break
    except OSError:
        pass
    missing = FEATURES - flags
    machine = platform.machine().lower()
    if machine not in {"x86_64", "amd64"}:
        print(f"[OK] CPU: arquitectura {machine or 'desconocida'}; el vector AVX-512 x86-64 descrito no aplica")
        return False
    if not flags:
        print("[?] CPU: no se pudieron leer las flags del procesador")
    elif missing:
        print(f"[OK] CPU: no presenta todas las extensiones requeridas; faltan {', '.join(sorted(missing))}")
    else:
        print(f"[RIESGO] CPU: cumple condiciones x86-64 ({', '.join(sorted(FEATURES))})")
    return not missing and bool(flags)


def intrinsic(binary):
    out = run([str(binary), "-XX:+UnlockDiagnosticVMOptions", "-XX:+PrintFlagsFinal",
               "-version"], timeout=15)
    m = re.search(r"UseBASE64Intrinsics\s*=\s*(true|false)", out, re.I)
    if not m:
        print(f"[?] Intrínseca Base64: no se pudo consultar en {binary}")
        return None
    active = m.group(1).lower() == "true"
    print(f"[{'RIESGO' if active else 'OK'}] UseBASE64Intrinsics={str(active).lower()} en {binary}")
    return active


def running_jvms():
    proc = Path("/proc")
    active = []
    for p in proc.iterdir() if proc.is_dir() else []:
        if not p.name.isdigit():
            continue
        try:
            exe = os.readlink(p / "exe")
            comm = (p / "comm").read_text().strip().lower()
        except OSError:
            continue
        if not ("java" in comm or exe.endswith("/java")):
            continue
        try:
            args = (p / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="ignore")
        except OSError:
            args = ""
        try:
            env = (p / "environ").read_bytes().replace(b"\0", b" ").decode(errors="ignore")
        except OSError:
            env = ""
        opts = args + " " + env
        mitigated = ("-XX:-UseBASE64Intrinsics" in opts or
                     "-XX:UseAVX=2" in opts)
        active.append((p.name, exe, mitigated))
    if not active:
        print("[i] JVM activas: no se detectaron procesos Java accesibles")
    for pid, exe, mitigated in active:
        state = "mitigación visible en argumentos/entorno" if mitigated else "sin mitigación visible; requiere revisión/reinicio tras parchear"
        print(f"[i] JVM activa PID {pid}: {exe} — {state}")
        assess_binary(exe, f"JVM activa PID {pid}")


def scan_project(root):
    root = Path(root).expanduser().resolve()
    if not root.is_dir():
        print(f"[!] Ruta de proyecto inexistente o no es directorio: {root}")
        return 2
    print(f"\n=== Indicadores estáticos en {root} ===")
    seen = 0
    hits = 0
    patterns = [re.compile(r"Base64\s*\.\s*(?:getDecoder|getMimeDecoder|getUrlDecoder)\s*\(\s*\)\s*\.\s*decode\s*\("),
               re.compile(r"(?:temurin|corretto|openjdk|amazoncorretto|bellsoft|sapmachine)[^\s\"']*[:@][^\s\"']+", re.I),
               re.compile(r"openjdk-(?:17|21|25|27)-(?:jre|jdk)[^\s\"']*", re.I),
               re.compile(r"(?:java\.version|sourceCompatibility|targetCompatibility|<maven\.compiler\.release>)[^\n]{0,100}", re.I)]
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for name in files:
            path = Path(base) / name
            if not (path.suffix.lower() in PROJECT_SUFFIXES or name.lower() in {"dockerfile", "jenkinsfile"}):
                continue
            seen += 1
            if seen > 5000:
                print("[i] límite de 5000 ficheros alcanzado")
                break
            try:
                lines = path.read_text(errors="ignore").splitlines()
            except OSError:
                continue
            for no, line in enumerate(lines, 1):
                for idx, pat in enumerate(patterns):
                    if pat.search(line):
                        label = ("uso potencial de Base64; confirmar que los datos son controlables por atacante"
                                 if idx == 0 else "declaración de runtime/versión; no equivale por sí sola a vulnerabilidad")
                        print(f"[INDICIO] {path.relative_to(root)}:{no}: {label}")
                        print(f"         {line.strip()[:220]}")
                        hits += 1
                        break
    if not hits:
        print("[i] Sin coincidencias en los ficheros examinados; no demuestra ausencia de Base64 ni de vulnerabilidad")
    print(f"[i] Ficheros examinados: {min(seen, 5000)}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="extras_java.py",
        description=f"Auditoría no destructiva de {CVE} (Java4Shell)")
    ap.add_argument("modo", choices=["java-audit"])
    ap.add_argument("--ruta", help="directorio de proyecto para inspección estática")
    a = ap.parse_args(argv)
    print(f"=== {CVE} / Java4Shell — comprobación local no destructiva ===")
    cpurisk = cpu_features()
    binaries = installed_jvms()
    if not binaries:
        print("[?] No se encontró una JVM instalada en rutas habituales")
    for binary in binaries:
        if assess_binary(binary):
            active = intrinsic(binary)
            if cpurisk and active:
                print("[!] Esta JVM reúne las condiciones de versión/CPU/intrínseca; el riesgo efectivo depende de entrada Base64 controlable por atacante.")
    running_jvms()
    print("\n[NO EXPLOTADO] No se envía payload de corrupción de memoria: podría causar DoS o RCE. La auditoría confirma condiciones de exposición, no demuestra explotación remota.")
    if a.ruta:
        return scan_project(a.ruta)
    return 0


if __name__ == "__main__":
    sys.exit(main())
