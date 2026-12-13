#!/usr/bin/env python3
"""Static audit of a Java repository for a Java 8 -> 17/21 upgrade.

Standard library only. Run: python3 audit.py /path/to/repo
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

VERSION = "1.0.0"

SEVERITIES = ("HIGH", "MEDIUM", "INFO")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", ".gradle", ".idea", "__pycache__",
             ".venv", "venv", ".settings"}
OUTPUT_DIRS = {"target", "build", "out"}
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass
class Finding:
    severity: str
    category: str
    rule: str
    file: str
    line: Optional[int]
    evidence: str
    why: str
    fix: str


# --------------------------------------------------------------------------
# File discovery and comment stripping
# --------------------------------------------------------------------------

def rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def walk(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d not in OUTPUT_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            try:
                if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
                    yield p
            except OSError:
                continue


def read_text(path: Path) -> Optional[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def _blank(segment: str) -> str:
    return "".join("\n" if c == "\n" else " " for c in segment)


def strip_c_comments(text: str, strip_strings: bool = False) -> str:
    """Blank out // and /* */ comments, keeping offsets and line numbers."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(_blank(text[i:j]))
            i = j
        elif c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append(_blank(text[i:j]))
            i = j
        elif c in ('"', "'"):
            if text.startswith(c * 3, i):  # Java text block
                j = text.find(c * 3, i + 3)
                j = n if j == -1 else j + 3
            else:
                j = i + 1
                while j < n and text[j] != c and text[j] != "\n":
                    j += 2 if text[j] == "\\" else 1
                j = min(j + 1, n)
            seg = text[i:j]
            if strip_strings and len(seg) >= 2:
                out.append(seg[0] + _blank(seg[1:-1]) + seg[-1])
            else:
                out.append(seg)
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def strip_xml_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", lambda m: _blank(m.group(0)), text, flags=re.S)


def strip_hash_comments(text: str) -> str:
    """Blank out # comments and // comments (YAML, shell, Dockerfile, Jenkins)."""
    lines = []
    for line in text.split("\n"):
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            lines.append("")
            continue
        m = re.search(r"\s#", line)
        if m:
            line = line[: m.start()]
        lines.append(line)
    return "\n".join(lines)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def line_text(text: str, line: Optional[int]) -> str:
    if line is None:
        return ""
    lines = text.split("\n")
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:160]
    return ""


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

# Removed from the JDK in Java 11 (JEP 320) unless noted.
REMOVED_MODULES = [
    ("jaxb", r"\bjavax\.xml\.bind\b", "JAXB (javax.xml.bind)",
     "JAXB was removed from the JDK in Java 11 (JEP 320). Code that relied on the JDK copy fails with \"package javax.xml.bind does not exist\" on JDK 11+.",
     "Add jakarta.xml.bind:jakarta.xml.bind-api plus a runtime such as org.glassfish.jaxb:jaxb-runtime. JAXB 2.3.x keeps the javax.xml.bind package; JAXB 3+ / Spring Boot 3 use jakarta.xml.bind.",
     "HIGH"),
    ("jaxws", r"\bjavax\.xml\.ws\b|\bjavax\.jws\b", "JAX-WS (javax.xml.ws / javax.jws)",
     "JAX-WS was removed from the JDK in Java 11 (JEP 320), together with the wsgen and wsimport tools.",
     "Add the JAX-WS API and a runtime (Eclipse Metro or Apache CXF), and generate stubs with the CXF or JAX-WS Maven plugin instead of the removed JDK tools.",
     "HIGH"),
    ("activation", r"\bjavax\.activation\b", "JavaBeans Activation Framework (javax.activation)",
     "JAF was removed from the JDK in Java 11 (JEP 320). JAXB depends on it.",
     "Add jakarta.activation:jakarta.activation-api (with com.sun.activation:jakarta.activation as the 1.2.x runtime).",
     "HIGH"),
    ("jsr250", r"\bjavax\.annotation\.(?!processing\b)[A-Z]\w*", "Common Annotations / JSR-250 (javax.annotation)",
     "@PostConstruct, @PreDestroy, @Resource, @Generated and the other JSR-250 annotations were removed from the JDK in Java 11 (JEP 320). javax.annotation.processing is part of java.compiler and is not affected.",
     "Add jakarta.annotation:jakarta.annotation-api. Many Spring Boot 2 starters bring it in transitively; confirm with mvn dependency:tree.",
     "HIGH"),
    ("jta", r"\bjavax\.transaction\b(?!\.xa\b)", "JTA (javax.transaction)",
     "The java.transaction module was removed from the JDK in Java 11 (JEP 320). javax.transaction.xa belongs to java.sql and is not affected.",
     "Add jakarta.transaction:jakarta.transaction-api (1.3.x keeps the javax.transaction package).",
     "HIGH"),
    ("corba", r"\bjavax\.corba\b|\borg\.omg\.(?:CORBA|CosNaming|PortableServer)\b|\bjavax\.rmi\.CORBA\b", "CORBA",
     "CORBA was deprecated in Java 9 and removed in Java 11 (JEP 320).",
     "Use a maintained CORBA implementation such as JacORB, or replace the CORBA integration.",
     "HIGH"),
    ("sun-base64", r"\bsun\.misc\.BASE64(?:Encoder|Decoder)\b", "sun.misc.BASE64Encoder / BASE64Decoder",
     "These internal BASE64 classes were removed in Java 9.",
     "Use java.util.Base64, which exists since Java 8.",
     "HIGH"),
    ("sun-unsafe", r"\bsun\.misc\.Unsafe\b", "sun.misc.Unsafe",
     "Unsafe is a JDK internal API. Direct use still compiles on 17/21 with a warning, but libraries that reach it by reflection fail with InaccessibleObjectException now that strong encapsulation is the default (JDK 16+, JEP 403).",
     "Upgrade the library that uses Unsafe to a release that supports JDK 17/21. As a short-term bridge only, add a targeted --add-opens and track its removal.",
     "MEDIUM"),
]

# Maven coordinates that supply APIs removed from the JDK.
REMOVED_COORDS = [
    ("jaxb", r"^(?:javax\.xml\.bind:jaxb-api|jakarta\.xml\.bind:jakarta\.xml\.bind-api)$"),
    ("jaxws", r"^(?:javax\.xml\.ws:jaxws-api|jakarta\.xml\.ws:jakarta\.xml\.ws-api)$"),
    ("activation", r"^(?:javax\.activation:(?:javax\.activation-api|activation)|jakarta\.activation:jakarta\.activation-api|com\.sun\.activation:javax\.activation)$"),
    ("jsr250", r"^(?:javax\.annotation:javax\.annotation-api|jakarta\.annotation:jakarta\.annotation-api)$"),
    ("jta", r"^jakarta\.transaction:jakarta\.transaction-api$"),
]

JAKARTA_PACKAGES = [
    ("javax.persistence", "jakarta.persistence", "JPA"),
    ("javax.validation", "jakarta.validation", "Bean Validation"),
    ("javax.servlet", "jakarta.servlet", "Servlet"),
    ("javax.mail", "jakarta.mail", "JavaMail"),
    ("javax.jms", "jakarta.jms", "JMS"),
    ("javax.ws.rs", "jakarta.ws.rs", "JAX-RS"),
    ("javax.ejb", "jakarta.ejb", "EJB"),
    ("javax.inject", "jakarta.inject", "Dependency Injection"),
]

# artifactId -> (minimum version known to work on JDK 21, why)
LIB_MINIMUMS = {
    "lombok": ("1.18.30", "Lombok hooks into javac internals; releases before 1.18.30 fail on JDK 21 during compilation."),
    "mockito-core": ("5.2.0", "Older Mockito bundles a Byte Buddy that does not understand JDK 21 class files; mocks fail with \"Could not initialize inline Byte Buddy mock maker\"."),
    "mockito-inline": ("4.11.0", "Older mockito-inline bundles a Byte Buddy that does not understand newer class files."),
    "byte-buddy": ("1.14.5", "Byte Buddy must recognise the class file version of the running JVM; releases before 1.14.x fail on JDK 21."),
    "byte-buddy-agent": ("1.14.5", "Byte Buddy must recognise the class file version of the running JVM; releases before 1.14.x fail on JDK 21."),
    "asm": ("9.5", "ASM must recognise the class file version (65 for Java 21); ASM before 9.5 throws IllegalArgumentException on JDK 21 bytecode."),
    "asm-commons": ("9.5", "ASM must recognise the class file version; ASM before 9.5 fails on JDK 21 bytecode."),
    "cglib": ("3.3.0", "cglib is unmaintained and bundles old ASM, which breaks on newer class file versions. Byte Buddy is the usual replacement."),
}
PLUGIN_MINIMUMS = {
    "maven-compiler-plugin": ("3.11.0", "Old compiler plugins bundle an old javac bridge and can fail on JDK 21; 3.11+ supports JDK 21.", "MEDIUM"),
    "maven-surefire-plugin": ("3.0.0", "Surefire 2.x has known issues running tests on newer JDKs; 3.x is recommended for JDK 17/21.", "MEDIUM"),
    "maven-failsafe-plugin": ("3.0.0", "Failsafe 2.x has known issues running tests on newer JDKs; 3.x is recommended for JDK 17/21.", "MEDIUM"),
    "jacoco-maven-plugin": ("0.8.11", "JaCoCo before 0.8.11 cannot read Java 21 class files (\"Unsupported class file major version 65\").", "HIGH"),
}

JVM_FLAGS = [
    ("cms-gc", r"-XX:[+-]UseConcMarkSweepGC\b", "HIGH",
     "the CMS collector was deprecated in JDK 9 and removed in JDK 14. The JVM prints \"Ignoring option UseConcMarkSweepGC; support was removed\" and runs a different collector, so GC behaviour changes without anyone choosing it.",
     "Remove CMS flags and use the default G1 collector (or ZGC for low pause times). Re-test latency and throughput."),
    ("cms-tuning", r"-XX:\+CMSParallelRemarkEnabled\b|-XX:CMSInitiatingOccupancyFraction=\S+|-XX:\+UseCMSInitiatingOccupancyOnly\b|-XX:CMS\w+", "MEDIUM",
     "CMS tuning flags are obsolete since CMS was removed in JDK 14 and are ignored with a warning.",
     "Remove CMS tuning; tune G1 instead (for example -XX:MaxGCPauseMillis)."),
    ("parnew", r"-XX:[+-]UseParNewGC\b", "HIGH",
     "ParNew was removed together with CMS in JDK 14.",
     "Remove the flag and use G1."),
    ("max-perm-size", r"-XX:MaxPermSize=\S+", "MEDIUM",
     "PermGen was removed in Java 8. On current JDKs the flag is ignored with a warning, and obsolete flags are removed in later releases, after which the JVM refuses to start.",
     "Remove it. To cap class metadata, use -XX:MaxMetaspaceSize."),
    ("perm-size", r"-XX:PermSize=\S+", "MEDIUM",
     "PermGen was removed in Java 8; this flag is obsolete.",
     "Remove it. Use -XX:MetaspaceSize if you need to set the initial metaspace size."),
    ("aggressive-opts", r"-XX:[+-]AggressiveOpts\b", "HIGH",
     "-XX:+AggressiveOpts was removed in JDK 11. An unrecognised VM option stops the JVM from starting.",
     "Remove the flag."),
    ("biased-locking", r"-XX:[+-]UseBiasedLocking\b", "MEDIUM",
     "Biased locking was disabled in JDK 15 and removed in JDK 18; the flag is obsolete and ignored.",
     "Remove the flag."),
    ("incgc", r"-Xincgc\b", "HIGH",
     "-Xincgc was removed in JDK 9 and stops the JVM from starting.",
     "Remove the flag."),
    ("legacy-gc-logging", r"-XX:[+-]PrintGCDetails\b|-XX:[+-]PrintGC\b|-XX:[+-]PrintGCDateStamps\b|-XX:[+-]PrintGCTimeStamps\b|-Xloggc:\S+|-XX:GCLogFileSize=\S+", "MEDIUM",
     "Legacy GC logging flags were replaced by unified logging in JDK 9 and removed afterwards; on JDK 17/21 they are rejected as obsolete or unrecognised.",
     "Use -Xlog:gc*:file=gc.log:time,uptime,level,tags:filecount=5,filesize=10m."),
    ("ignore-unrecognized", r"-XX:\+IgnoreUnrecognizedVMOptions\b", "INFO",
     "This flag hides removed options, which can mask startup problems during an upgrade.",
     "Drop it once in staging to see which flags the new JDK rejects."),
]

TLS_PATTERNS = [
    ("sslv3", r"(?<![\w.])SSLv3(?![\w.])", "HIGH",
     "SSLv3 is broken (POODLE) and disabled by default.",
     "Remove SSLv3; allow TLSv1.2 and TLSv1.3 only."),
    ("tls1.0-1.1", r"(?<![\w.])(?:TLSv1\.1|TLSv1(?:\.0)?)(?![\d.])", "HIGH",
     "TLS 1.0 and 1.1 are disabled by default in JDK 11.0.11+, 17 and 21 (jdk.tls.disabledAlgorithms). Clients or servers pinned to these protocols fail to handshake after the upgrade.",
     "Enable TLSv1.2 and TLSv1.3, and confirm partner endpoints support TLS 1.2 before rollout."),
]

CRYPTO_CONTEXT = re.compile(
    r"MessageDigest|DigestUtils|getInstance|\bssl\b|\btls\b|password|passwd|keystore|truststore|"
    r"certificate|signature|disabledAlgorithms|Cipher|Hmac|checksum",
    re.I,
)
WEAK_DIGESTS = [
    ("md5", r"(?<![\w-])(?:MD5|HmacMD5|MD5withRSA)(?![\w])", "MEDIUM",
     "MD5 is broken for cryptographic use and disabled for certificate signatures in modern JDKs (jdk.certpath.disabledAlgorithms).",
     "Use SHA-256 or better for signatures and integrity; use bcrypt, Argon2 or PBKDF2 for passwords."),
    ("sha1", r"(?<![\w-])(?:SHA-?1|HmacSHA1|SHA1withRSA)(?![\w])", "MEDIUM",
     "SHA-1 is deprecated for signatures and disabled for TLS certificate signatures in modern JDKs.",
     "Use SHA-256 or better."),
]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def parse_version(v: str) -> Tuple[int, ...]:
    m = re.match(r"\d+(?:\.\d+)*", v.strip())
    if not m:
        return (0,)
    return tuple(int(x) for x in m.group(0).split("."))


def version_lt(a: str, b: str) -> bool:
    va, vb = list(parse_version(a)), list(parse_version(b))
    n = max(len(va), len(vb))
    va += [0] * (n - len(va))
    vb += [0] * (n - len(vb))
    return va < vb


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def child(el: ET.Element, name: str) -> Optional[ET.Element]:
    for c in el:
        if local(c.tag) == name:
            return c
    return None


def text_of(el: Optional[ET.Element]) -> str:
    return (el.text or "").strip() if el is not None else ""


def find_line(text: str, needle: str) -> Optional[int]:
    idx = text.find(needle)
    return None if idx == -1 else line_of(text, idx)


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------

class Audit:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.findings: List[Finding] = []
        self.files_scanned = 0
        self.container_files: List[Path] = []
        self.memory_flag_seen = False
        self.jakarta: Dict[str, List[Tuple[Path, List[int]]]] = {}
        self.declared_ee_apis: set = set()
        self._jakarta_done = False

    def add(self, severity, category, rule, path, line, evidence, why, fix):
        file = rel(self.root, path) if isinstance(path, Path) else path
        self.findings.append(Finding(severity, category, rule, file, line, evidence, why, fix))

    def classify(self, p: Path) -> Optional[str]:
        name = p.name
        if name.endswith(".java"):
            return "java"
        if name == "pom.xml":
            return "pom"
        if fnmatch.fnmatch(name, "build.gradle*"):
            return "gradle"
        if (fnmatch.fnmatch(name, "Dockerfile*") or name.endswith(".dockerfile")
                or fnmatch.fnmatch(name, "*.sh") or fnmatch.fnmatch(name, "*.yml")
                or fnmatch.fnmatch(name, "*.yaml") or fnmatch.fnmatch(name, "*.conf")
                or fnmatch.fnmatch(name, "*.properties") or fnmatch.fnmatch(name, "*.env")
                or fnmatch.fnmatch(name, "Jenkinsfile*") or name in ("Procfile", "entrypoint.sh")):
            return "runtime"
        if name.endswith(".xml"):
            return "xmlconfig"
        return None

    def run(self, jars: List[Path]) -> None:
        for p in walk(self.root):
            kind = self.classify(p)
            if kind is None:
                continue
            text = read_text(p)
            if text is None:
                continue
            self.files_scanned += 1
            if kind == "java":
                code = strip_c_comments(text)
                self.check_removed_modules(p, code, text)
                self.check_jakarta(p, strip_c_comments(text, strip_strings=True))
                self.check_tls(p, code, text)
            elif kind == "pom":
                clean = strip_xml_comments(text)
                self.check_pom(p, clean, text)
                self.check_removed_modules(p, clean, text, in_build_file=True)
            elif kind == "gradle":
                clean = strip_c_comments(text)
                self.check_gradle(p, clean, text)
                self.check_removed_modules(p, clean, text, in_build_file=True)
            elif kind == "runtime":
                clean = strip_hash_comments(text)
                if self.is_container_file(p, text):
                    self.container_files.append(p)
                self.check_jvm_flags(p, clean, text)
                self.check_tls(p, clean, text)
            elif kind == "xmlconfig":
                self.check_tls(p, strip_xml_comments(text), text)
        self.check_container_memory()
        for jar in jars:
            self.run_jdeps(jar)

    @staticmethod
    def is_container_file(p: Path, text: str) -> bool:
        name = p.name
        if fnmatch.fnmatch(name, "Dockerfile*") or name.endswith(".dockerfile"):
            return True
        if (fnmatch.fnmatch(name, "docker-compose*.y*ml") or fnmatch.fnmatch(name, "compose*.y*ml")):
            return True
        if name.endswith((".yml", ".yaml")) and re.search(r"^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Pod|Job|CronJob)\b", text, re.M):
            return True
        return False

    # ---- removed modules -------------------------------------------------
    def check_removed_modules(self, p: Path, clean: str, raw: str, in_build_file: bool = False) -> None:
        for rule, pattern, label, why, fix, sev in REMOVED_MODULES:
            for m in re.finditer(pattern, clean):
                ln = line_of(clean, m.start())
                if in_build_file and self.is_replacement_coordinate(clean, m.start(), ln):
                    # The standalone replacement artifact (for example javax.xml.bind:jaxb-api)
                    # is reported separately as INFO by the dependency check.
                    continue
                self.add(sev, "removed-jdk-modules", rule, p, ln, line_text(raw, ln), f"{label}: {why}", fix)

    def is_replacement_coordinate(self, clean: str, pos: int, ln: int) -> bool:
        line = clean.split("\n")[ln - 1]
        xml_group = re.search(r"<groupId>\s*([\w.]+)\s*</groupId>", line)
        if xml_group:
            gid = xml_group.group(1)
            block_start = clean.rfind("<dependency>", 0, pos)
            block_end = clean.find("</dependency>", pos)
            block = clean[block_start:block_end] if block_start != -1 and block_end != -1 else line
            am = re.search(r"<artifactId>\s*([\w.-]+)\s*</artifactId>", block)
            coord = f"{gid}:{am.group(1) if am else ''}"
            return any(re.match(pat, coord) for _, pat in REMOVED_COORDS)
        # Gradle: 'javax.xml.bind:jaxb-api:2.3.1'
        gm = re.search(r"([\w.]+):([\w.-]+)(?::[\w.\-]+)?", line)
        if gm:
            coord = f"{gm.group(1)}:{gm.group(2)}"
            return any(re.match(pat, coord) for _, pat in REMOVED_COORDS)
        return False

    # ---- jakarta --------------------------------------------------------
    def check_jakarta(self, p: Path, code: str) -> None:
        for pkg, _repl, _label in JAKARTA_PACKAGES:
            imported = [line_of(code, m.start()) for m in
                        re.finditer(r"^[ \t]*import\s+(?:static\s+)?" + re.escape(pkg) + r"\.", code, re.M)]
            lines = imported
            if not imported:
                lines = sorted({line_of(code, m.start()) for m in
                                re.finditer(r"(?<![\w.])" + re.escape(pkg) + r"\.[A-Z]\w*", code)})
            if lines:
                self.jakarta.setdefault(pkg, []).append((p, lines))

    def finish_jakarta(self) -> None:
        if self._jakarta_done:
            return
        self._jakarta_done = True
        for pkg, repl, label in JAKARTA_PACKAGES:
            entries = self.jakarta.get(pkg)
            if not entries:
                continue
            total = sum(len(l) for _, l in entries)
            for p, lines in entries:
                shown = ", ".join(str(x) for x in lines[:10]) + (" ..." if len(lines) > 10 else "")
                self.add("INFO", "jakarta-namespace", pkg, p, lines[0],
                         f"{len(lines)} reference(s) on line(s) {shown}",
                         f"{label}: {pkg} is the Java EE namespace. It keeps working on Spring Boot 2.x / Java EE running on JDK 17 or 21, "
                         f"but Spring Boot 3 and Jakarta EE 9+ use {repl}. Repo total for {pkg}: {total} reference(s) in {len(entries)} file(s).",
                         f"Only when moving to Spring Boot 3: rename {pkg} to {repl}. The OpenRewrite recipe "
                         "org.openrewrite.java.migrate.jakarta.JavaxMigrationToJakarta does this mechanically. Leave it unchanged while on Boot 2.")

    # ---- Maven ----------------------------------------------------------
    def check_pom(self, p: Path, clean: str, raw: str) -> None:
        try:
            root = ET.fromstring(clean)
        except ET.ParseError as e:
            self.add("INFO", "build-tooling", "pom-parse", p, e.position[0], "",
                     f"pom.xml could not be parsed as XML ({e}); version and plugin checks were skipped for this file.",
                     "Fix the XML so the audit can read it.")
            return
        props: Dict[str, str] = {}
        props_el = child(root, "properties")
        if props_el is not None:
            for c in props_el:
                props[local(c.tag)] = text_of(c)

        def resolve(v: str) -> str:
            seen = 0
            while True:
                m = re.fullmatch(r"\$\{([^}]+)\}", v.strip())
                if not m or m.group(1) not in props or seen > 5:
                    return v.strip()
                v = props[m.group(1)]
                seen += 1

        seen_java: set = set()
        for key in ("maven.compiler.release", "maven.compiler.source", "maven.compiler.target", "java.version"):
            if key in props:
                ln = find_line(clean, f"<{key}>")
                self.flag_java_version(p, resolve(props[key]), f"<{key}>", seen_java, ln)
        for m in re.finditer(r"<(release|source|target)>\s*([^<\s]+)\s*</\1>", clean):
            self.flag_java_version(p, resolve(m.group(2)), f"<{m.group(1)}>", seen_java, line_of(clean, m.start()))

        parent = child(root, "parent")
        if parent is not None and text_of(child(parent, "artifactId")) == "spring-boot-starter-parent":
            v = resolve(text_of(child(parent, "version")))
            self.flag_boot(p, clean, v, "parent spring-boot-starter-parent")
        for el in root.iter():
            if local(el.tag) == "dependency" and text_of(child(el, "artifactId")) == "spring-boot-dependencies":
                self.flag_boot(p, clean, resolve(text_of(child(el, "version"))), "spring-boot-dependencies BOM")

        versions: Dict[str, str] = {}
        for el in root.iter():
            if local(el.tag) in ("dependency", "plugin"):
                art = text_of(child(el, "artifactId"))
                ver = resolve(text_of(child(el, "version")))
                if art and ver and not ver.startswith("$"):
                    versions.setdefault(art, ver)
        for art, ver in versions.items():
            self.flag_library(p, clean, art, ver)

        for el in root.iter():
            if local(el.tag) == "dependency":
                gid = text_of(child(el, "groupId"))
                aid = text_of(child(el, "artifactId"))
                coord = f"{gid}:{aid}"
                for rule, pat in REMOVED_COORDS:
                    if re.match(pat, coord) and (coord, p) not in self.declared_ee_apis:
                        self.declared_ee_apis.add((coord, p))
                        ln = find_line(clean, f"<artifactId>{aid}</artifactId>")
                        self.add("INFO", "removed-jdk-modules", f"{rule}-dependency", p, ln, coord,
                                 "This dependency provides an API that Java 11 removed from the JDK, so the API is already supplied outside the JDK. Good for the JDK upgrade.",
                                 "Keep it. When moving to Spring Boot 3, align it with the jakarta.* artifacts that Boot 3 manages.")

    def flag_java_version(self, p, value, key, seen, ln):
        v = value.strip()
        norm = v[2:] if v.startswith("1.") else v
        if not norm.isdigit() or v in seen:
            return
        seen.add(v)
        n = int(norm)
        if n <= 8:
            self.add("MEDIUM", "build-tooling", "java-version", p, ln, f"{key} = {v}",
                     f"The build targets Java {n}. JDK 21 can still produce Java 8 bytecode with --release 8, and keeping the old target is the right first step, but it marks a codebase that has not moved yet.",
                     "Compile on JDK 21 with --release 8 and run the tests first. Raise the release level only after the application runs on the JDK 21 runtime.")
        elif n < 17:
            self.add("INFO", "build-tooling", "java-version", p, ln, f"{key} = {v}",
                     f"The build targets Java {n} bytecode, which is fine as an intermediate step on JDK 21.",
                     "After the application is stable on the JDK 21 runtime, raise --release to 21.")

    def flag_boot(self, p, clean, v, what):
        if not v or v.startswith("$") or not parse_version(v)[0]:
            return
        ln = find_line(clean, v)
        t = parse_version(v)
        if t < (2, 5):
            self.add("HIGH", "build-tooling", "spring-boot-version", p, ln, f"{what} {v}",
                     f"Spring Boot {v} predates JDK 17 support (added in 2.5). Startup or dependency failures on JDK 17/21 are likely.",
                     "Upgrade to Spring Boot 2.7.x first, stabilise on JDK 17/21, then plan Spring Boot 3.")
        elif t < (2, 7):
            self.add("MEDIUM", "build-tooling", "spring-boot-version", p, ln, f"{what} {v}",
                     f"Spring Boot {v} supports JDK 17 but is out of support and older than the 2.7 line used as the bridge to Boot 3.",
                     "Upgrade to Spring Boot 2.7.x, then plan Spring Boot 3.")
        elif t < (3, 0):
            self.add("MEDIUM", "build-tooling", "spring-boot-version", p, ln, f"{what} {v}",
                     f"Spring Boot {v} is the last 2.x line. It runs on JDK 17 and generally on JDK 21, but 2.x no longer receives open-source updates and uses the javax.* namespace.",
                     "Use 2.7 as the staging point on JDK 21, then upgrade to Spring Boot 3.x.")
        elif t < (3, 2):
            self.add("INFO", "build-tooling", "spring-boot-version", p, ln, f"{what} {v}",
                     f"Spring Boot {v} supports Java 17; Java 21 support was added in Spring Boot 3.2.",
                     "Upgrade to a current Spring Boot 3.x release.")

    def flag_library(self, p, clean, art, ver):
        ln = find_line(clean, f"<artifactId>{art}</artifactId>")
        if art in LIB_MINIMUMS:
            minimum, why = LIB_MINIMUMS[art]
            if version_lt(ver, minimum):
                self.add("HIGH", "build-tooling", art, p, ln, f"{art} {ver}",
                         f"{art} {ver} is older than {minimum}, the first release known to support JDK 21. {why}",
                         f"Upgrade {art} to {minimum} or newer.")
        if art in PLUGIN_MINIMUMS:
            minimum, why, sev = PLUGIN_MINIMUMS[art]
            if version_lt(ver, minimum):
                self.add(sev, "build-tooling", art, p, ln, f"{art} {ver}",
                         f"{art} {ver} is older than {minimum}. {why}",
                         f"Upgrade {art} to {minimum} or newer.")

    # ---- Gradle ---------------------------------------------------------
    def check_gradle(self, p: Path, clean: str, raw: str) -> None:
        seen: set = set()
        pattern = (r"(?:sourceCompatibility|targetCompatibility)\s*=?\s*(?:JavaVersion\.VERSION_)?['\"]?([\d._]+)"
                   r"|JavaLanguageVersion\.of\(\s*(\d+)\s*\)"
                   r"|options\.release(?:\.set)?\s*\(?\s*(\d+)"
                   r"|jvmTarget\s*=\s*['\"]([\d.]+)")
        for m in re.finditer(pattern, clean):
            v = next(g for g in m.groups() if g).replace("_", ".")
            key = m.group(0).split("=")[0].split("(")[0].strip()
            self.flag_java_version(p, v, key, seen, line_of(clean, m.start()))
        boot_patterns = (r"org\.springframework\.boot['\"]?\s*\)?\s*version\s*['\"]([^'\"]+)['\"]",
                         r"springframework\.boot:spring-boot[\w-]*:(\d[\w.\-]*)",
                         r"springframework\.boot['\"]?\s*,\s*version\s*[:=]?\s*['\"]([^'\"]+)['\"]")
        booted = set()
        for bp in boot_patterns:
            for m in re.finditer(bp, clean):
                if m.group(1) not in booted:
                    booted.add(m.group(1))
                    self.flag_boot(p, clean, m.group(1), "Spring Boot")
        for art, (minimum, why) in LIB_MINIMUMS.items():
            for m in re.finditer(r"[:'\"]" + re.escape(art) + r":(\d[\w.\-]*)", clean):
                ver = m.group(1)
                if version_lt(ver, minimum):
                    ln = line_of(clean, m.start())
                    self.add("HIGH", "build-tooling", art, p, ln, line_text(raw, ln),
                             f"{art} {ver} is older than {minimum}, the first release known to support JDK 21. {why}",
                             f"Upgrade {art} to {minimum} or newer.")
        for m in re.finditer(r"jacoco\s*\{[^}]*?toolVersion\s*=?\s*['\"]([\d.]+)['\"]", clean, re.S):
            if version_lt(m.group(1), "0.8.11"):
                self.add("HIGH", "build-tooling", "jacoco", p, line_of(clean, m.start()), f"jacoco toolVersion {m.group(1)}",
                         "JaCoCo before 0.8.11 cannot read Java 21 class files.", "Set the JaCoCo toolVersion to 0.8.11 or newer.")

    # ---- JVM flags -------------------------------------------------------
    def check_jvm_flags(self, p: Path, clean: str, raw: str) -> None:
        taken: List[Tuple[int, int]] = []
        for rule, pattern, sev, why, fix in JVM_FLAGS:
            for m in re.finditer(pattern, clean):
                if any(a <= m.start() < b for a, b in taken):
                    continue
                taken.append((m.start(), m.end()))
                ln = line_of(clean, m.start())
                self.add(sev, "jvm-flags", rule, p, ln, line_text(raw, ln), f"{why[0].upper()}{why[1:]}", fix)
        if re.search(r"-XX:MaxRAMPercentage|-XX:MaxRAMFraction|-XX:InitialRAMPercentage|-Xmx\d", clean):
            self.memory_flag_seen = True

    def check_container_memory(self) -> None:
        if self.container_files and not self.memory_flag_seen:
            p = self.container_files[0]
            names = ", ".join(rel(self.root, c) for c in self.container_files[:5])
            self.add("INFO", "jvm-flags", "container-memory", p, None, names,
                     "Container files were found, but no heap sizing (-XX:MaxRAMPercentage or -Xmx) was found in the scanned config. "
                     "The JDK is container-aware by default, but sizes the heap to at most 25% of the container memory limit, which often wastes memory.",
                     "Set -XX:MaxRAMPercentage=70.0 (tune after measuring), or a fixed -Xmx that leaves room for metaspace, thread stacks and direct buffers.")

    # ---- TLS / crypto ---------------------------------------------------
    def check_tls(self, p: Path, clean: str, raw: str) -> None:
        for rule, pattern, sev, why, fix in TLS_PATTERNS:
            for m in re.finditer(pattern, clean):
                ln = line_of(clean, m.start())
                self.add(sev, "tls-crypto", rule, p, ln, line_text(raw, ln), f"{why[0].upper()}{why[1:]}", fix)
        for rule, pattern, sev, why, fix in WEAK_DIGESTS:
            for m in re.finditer(pattern, clean):
                ln = line_of(clean, m.start())
                if not CRYPTO_CONTEXT.search(line_text(clean, ln)):
                    continue
                self.add(sev, "tls-crypto", rule, p, ln, line_text(raw, ln), f"{why[0].upper()}{why[1:]}", fix)

    # ---- jdeps ------------------------------------------------------------
    def run_jdeps(self, jar: Path) -> None:
        label = rel(self.root, jar)
        jdeps = shutil.which("jdeps")
        if not jdeps:
            self.add("INFO", "jdk-internals", "jdeps-missing", label, None, "",
                     "jdeps was not found on PATH, so the JDK internal API scan was skipped.",
                     "Use a full JDK (jdeps ships with the JDK), not a JRE.")
            return
        if not jar.exists():
            self.add("INFO", "jdk-internals", "jar-missing", label, None, "",
                     f"{jar} does not exist.", "Build first (mvn -DskipTests package) or pass the correct path.")
            return
        cmd = [jdeps, "--jdk-internals"]
        lib = (jar / "lib") if jar.is_dir() else (jar.parent / "lib")
        if lib.is_dir():
            cmd += ["--class-path", str(lib / "*")]
        cmd.append(str(jar))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.add("INFO", "jdk-internals", "jdeps-error", label, None, "", f"jdeps failed: {e}", "Run jdeps manually.")
            return
        out = proc.stdout + "\n" + proc.stderr
        deps: Dict[str, set] = {}
        for line in out.splitlines():
            m = re.match(r"\s+(\S+)\s+->\s+(\S+)\s+JDK internal API", line)
            if m:
                deps.setdefault(m.group(2), set()).add(m.group(1))
        if not deps:
            if proc.returncode != 0:
                msg = [l for l in (proc.stderr or proc.stdout).strip().splitlines() if l.strip()]
                self.add("INFO", "jdk-internals", "jdeps-error", label, None, "",
                         "jdeps could not analyse the artifact: " + (msg[0] if msg else f"exit code {proc.returncode}"),
                         "Check that the path is a JAR or a classes directory.")
            else:
                self.add("INFO", "jdk-internals", "jdeps-clean", label, None, "",
                         "jdeps --jdk-internals found no dependencies on JDK internal APIs.", "None.")
            return
        for internal, users in sorted(deps.items()):
            su = sorted(users)
            users_s = ", ".join(su[:6]) + (f" ... (+{len(su) - 6} more)" if len(su) > 6 else "")
            self.add("MEDIUM", "jdk-internals", "internal-api", label, None, f"{users_s} -> {internal}",
                     f"{internal} is a JDK internal API, used by {len(su)} class(es). Internal APIs are strongly encapsulated since JDK 16/17 and may change or disappear; reflective access fails unless the package is opened.",
                     "Upgrade the library that uses it or replace the call. Treat --add-opens / --add-exports as a temporary bridge.")

    # ---- results ----------------------------------------------------------
    def sorted_findings(self) -> List[Finding]:
        self.finish_jakarta()
        return sorted(self.findings, key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.file, f.line or 0, f.rule))

    def counts(self) -> Dict[str, int]:
        self.finish_jakarta()
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c


CATEGORY_TITLES = {
    "removed-jdk-modules": "Removed Java EE / CORBA modules and JDK internals",
    "jakarta-namespace": "Jakarta EE namespace (Spring Boot 3)",
    "build-tooling": "Java version, Spring Boot, plugins and bytecode libraries",
    "jvm-flags": "JVM and GC flags",
    "tls-crypto": "TLS and crypto",
    "jdk-internals": "jdeps --jdk-internals",
}


def render_markdown(audit: Audit) -> str:
    findings = audit.sorted_findings()
    c = audit.counts()
    target = audit.root.name or str(audit.root)
    lines = [
        "# Java 8 to 21 upgrade audit",
        "",
        f"- Target: {target}",
        f"- Files scanned: {audit.files_scanned}",
        f"- Findings: {len(findings)}",
        "",
        "| Severity | Count | Meaning |",
        "|---|---:|---|",
        f"| HIGH | {c['HIGH']} | Likely to break compilation, tests or startup on JDK 17/21 |",
        f"| MEDIUM | {c['MEDIUM']} | Build targets an old release, deprecated flags, unsupported versions, weak crypto |",
        f"| INFO | {c['INFO']} | Planning information, such as the Spring Boot 3 namespace change |",
        "",
    ]
    if findings:
        by_cat: Dict[str, Dict[str, int]] = {}
        for f in findings:
            by_cat.setdefault(f.category, {s: 0 for s in SEVERITIES})[f.severity] += 1
        lines += ["| Category | HIGH | MEDIUM | INFO |", "|---|---:|---:|---:|"]
        for cat in CATEGORY_TITLES:
            if cat in by_cat:
                cc = by_cat[cat]
                lines.append(f"| {CATEGORY_TITLES[cat]} | {cc['HIGH']} | {cc['MEDIUM']} | {cc['INFO']} |")
        lines.append("")
    else:
        lines += ["No issues found by the static checks.", ""]

    for sev in SEVERITIES:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        lines += [f"## {sev} ({len(group)})", ""]
        current_cat = None
        for f in group:
            if f.category != current_cat:
                current_cat = f.category
                lines += [f"### {CATEGORY_TITLES.get(f.category, f.category)}", ""]
            loc = f.file + (f":{f.line}" if f.line else "")
            lines.append(f"- **{loc}** [{f.rule}]")
            if f.evidence:
                lines.append(f"  - Evidence: {f.evidence.replace(chr(96), chr(39))}")
            lines.append(f"  - Why: {f.why}")
            lines.append(f"  - Fix: {f.fix}")
        lines.append("")
    lines += ["---", "",
              "Static analysis only. It lists known upgrade blockers in source, build files and runtime config; "
              "it does not replace compiling and running the test suite on the target JDK.", ""]
    return "\n".join(lines)


def render_json(audit: Audit) -> str:
    data = {
        "tool": "java-8-to-21-audit-toolkit",
        "version": VERSION,
        "target": str(audit.root),
        "files_scanned": audit.files_scanned,
        "summary": audit.counts(),
        "findings": [asdict(f) for f in audit.sorted_findings()],
    }
    return json.dumps(data, indent=2) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="audit.py",
        description="Static audit of a Java repository for a Java 8 -> 17/21 upgrade (Python standard library only).",
    )
    ap.add_argument("repo", help="path to the Java repository to audit")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown", help="report format (default: markdown)")
    ap.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    ap.add_argument("--jar", action="append", default=[],
                    help="JAR or classes directory to scan with 'jdeps --jdk-internals' (repeatable)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = ap.parse_args(argv)

    root = Path(args.repo)
    if not root.is_dir():
        print(f"audit.py: {args.repo}: not a directory", file=sys.stderr)
        return 2

    audit = Audit(root)
    audit.run([Path(j) for j in args.jar])
    report = render_json(audit) if args.format == "json" else render_markdown(audit)
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        c = audit.counts()
        print(f"Report written to {args.output} (HIGH {c['HIGH']}, MEDIUM {c['MEDIUM']}, INFO {c['INFO']})", file=sys.stderr)
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
