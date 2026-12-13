"""Tests for audit.py. Run: python3 -m unittest discover -s tests -v"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / "audit.py"
SAMPLE = ROOT / "sample-legacy-app"
sys.path.insert(0, str(ROOT))

import audit  # noqa: E402


def run_json(repo, *extra):
    proc = subprocess.run([sys.executable, str(AUDIT), str(repo), "--format", "json", *extra],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def rules(report, category=None, severity=None):
    return {f["rule"] for f in report["findings"]
            if (category is None or f["category"] == category)
            and (severity is None or f["severity"] == severity)}


class TempRepo:
    def __init__(self, files):
        self.dir = Path(tempfile.mkdtemp(prefix="audit-test-"))
        for rel, content in files.items():
            p = self.dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class SampleLegacyAppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_json(SAMPLE)
        cls.findings = cls.report["findings"]

    def located(self, rule):
        return [(f["file"], f["line"]) for f in self.findings if f["rule"] == rule]

    # 1. Removed Java EE / CORBA modules
    def test_removed_modules_detected(self):
        found = rules(self.report, "removed-jdk-modules", "HIGH")
        for rule in ("jaxb", "activation", "jsr250", "sun-base64"):
            self.assertIn(rule, found)

    def test_removed_module_line_numbers_are_exact(self):
        self.assertIn(("src/main/java/com/example/legacy/OrderXmlExporter.java", 3), self.located("jaxb"))
        self.assertIn(("src/main/java/com/example/legacy/OrderXmlExporter.java", 6), self.located("jsr250"))

    def test_commented_code_is_ignored(self):
        self.assertNotIn("jaxws", rules(self.report))
        self.assertNotIn(("start.sh", 6), self.located("cms-gc"))

    def test_jdk_packages_that_were_not_removed_are_ignored(self):
        files_lines = {(f["file"], f["line"]) for f in self.findings if f["category"] == "removed-jdk-modules"}
        # javax.annotation.processing (line 7) and javax.transaction.xa (line 8) are still in the JDK
        self.assertNotIn(("src/main/java/com/example/legacy/OrderXmlExporter.java", 7), files_lines)
        self.assertNotIn(("src/main/java/com/example/legacy/OrderXmlExporter.java", 8), files_lines)

    def test_standalone_jaxb_dependency_is_info_not_high(self):
        self.assertIn("jaxb-dependency", rules(self.report, "removed-jdk-modules", "INFO"))
        self.assertNotIn(("pom.xml", 29), self.located("jaxb"))

    # 2. Jakarta namespace
    def test_jakarta_namespace_counted(self):
        jakarta = [f for f in self.findings if f["category"] == "jakarta-namespace"]
        self.assertEqual({f["rule"] for f in jakarta},
                         {"javax.persistence", "javax.servlet", "javax.validation", "javax.jms", "javax.mail"})
        self.assertTrue(all(f["severity"] == "INFO" for f in jakarta))
        persistence = next(f for f in jakarta if f["rule"] == "javax.persistence")
        self.assertEqual(persistence["line"], 3)
        self.assertIn("2 reference(s)", persistence["evidence"])

    # 3. Build tooling
    def test_java_8_target_detected(self):
        self.assertIn(("pom.xml", 18), self.located("java-version"))

    def test_old_spring_boot_detected(self):
        boot = [f for f in self.findings if f["rule"] == "spring-boot-version"]
        self.assertEqual(len(boot), 1)
        self.assertEqual(boot[0]["severity"], "HIGH")
        self.assertIn("2.3.12", boot[0]["evidence"])

    def test_old_libraries_and_plugins_detected(self):
        found = rules(self.report, "build-tooling")
        for rule in ("lombok", "mockito-core", "byte-buddy", "asm", "cglib",
                     "jacoco-maven-plugin", "maven-compiler-plugin", "maven-surefire-plugin"):
            self.assertIn(rule, found)
        lombok = next(f for f in self.findings if f["rule"] == "lombok")
        self.assertIn("1.18.16", lombok["evidence"])  # resolved from ${lombok.version}

    # 4. JVM flags
    def test_jvm_flags_detected(self):
        found = rules(self.report, "jvm-flags")
        for rule in ("cms-gc", "max-perm-size", "legacy-gc-logging", "perm-size", "cms-tuning",
                     "parnew", "aggressive-opts", "biased-locking", "incgc"):
            self.assertIn(rule, found)

    def test_container_with_explicit_xmx_is_not_reported(self):
        # start.sh sets -Xmx, so heap sizing exists
        self.assertNotIn("container-memory", rules(self.report, "jvm-flags"))

    # 5. TLS / crypto
    def test_tls_and_crypto_detected(self):
        tls = [f for f in self.findings if f["category"] == "tls-crypto"]
        self.assertEqual(sum(1 for f in tls if f["rule"] == "tls1.0-1.1"), 3)
        self.assertEqual(sum(1 for f in tls if f["rule"] == "sslv3"), 1)
        self.assertIn(("src/main/java/com/example/legacy/OrderController.java", 28), self.located("md5"))

    # report structure
    def test_every_finding_has_required_fields(self):
        for f in self.findings:
            for key in ("severity", "category", "rule", "file", "line", "evidence", "why", "fix"):
                self.assertIn(key, f)
            self.assertIn(f["severity"], ("HIGH", "MEDIUM", "INFO"))
            self.assertTrue(f["why"] and f["fix"])

    def test_summary_matches_findings(self):
        for sev in ("HIGH", "MEDIUM", "INFO"):
            self.assertEqual(self.report["summary"][sev], sum(1 for f in self.findings if f["severity"] == sev))

    def test_findings_sorted_by_severity(self):
        order = [audit.SEVERITY_RANK[f["severity"]] for f in self.findings]
        self.assertEqual(order, sorted(order))


class CliTest(unittest.TestCase):
    def test_markdown_is_default(self):
        proc = subprocess.run([sys.executable, str(AUDIT), str(SAMPLE)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(proc.stdout.startswith("# Java 8 to 21 upgrade audit"))
        self.assertIn("| Severity | Count | Meaning |", proc.stdout)
        self.assertIn("## HIGH", proc.stdout)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.md"
            proc = subprocess.run([sys.executable, str(AUDIT), str(SAMPLE), "--output", str(out)],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            self.assertIn("## HIGH", out.read_text())

    def test_missing_directory_returns_2(self):
        proc = subprocess.run([sys.executable, str(AUDIT), "/nonexistent/path"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)

    def test_shell_wrapper(self):
        if shutil.which("bash") is None:
            self.skipTest("bash not available")
        proc = subprocess.run(["bash", str(ROOT / "audit.sh"), str(SAMPLE), "--format", "json"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["summary"]["HIGH"], run_json(SAMPLE)["summary"]["HIGH"])


@unittest.skipUnless(shutil.which("jdeps") and shutil.which("javac") and shutil.which("jar"),
                     "JDK tools not available")
class JdepsTest(unittest.TestCase):
    def test_internal_api_usage_in_jar_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "A.java"
            src.write_text("import sun.misc.Unsafe;\npublic class A { Unsafe u; }\n")
            subprocess.run(["javac", str(src)], cwd=d, capture_output=True, check=True)
            jar = Path(d) / "a.jar"
            subprocess.run(["jar", "cf", str(jar), "A.class"], cwd=d, capture_output=True, check=True)
            report = run_json(SAMPLE, "--jar", str(jar))
            hits = [f for f in report["findings"] if f["rule"] == "internal-api"]
            self.assertEqual(len(hits), 1)
            self.assertIn("sun.misc.Unsafe", hits[0]["evidence"])

    def test_missing_jar_is_reported_as_info(self):
        report = run_json(SAMPLE, "--jar", "/nonexistent/app.jar")
        self.assertIn("jar-missing", rules(report, "jdk-internals"))


CLEAN_POM = """<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.3.5</version>
  </parent>
  <properties>
    <java.version>21</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.projectlombok</groupId>
      <artifactId>lombok</artifactId>
      <version>1.18.34</version>
    </dependency>
  </dependencies>
  <build><plugins>
    <plugin>
      <artifactId>maven-compiler-plugin</artifactId>
      <version>3.13.0</version>
      <configuration><release>21</release></configuration>
    </plugin>
  </plugins></build>
</project>
"""


class CleanFixtureTest(unittest.TestCase):
    def test_modern_project_has_no_findings(self):
        repo = TempRepo({
            "pom.xml": CLEAN_POM,
            "src/main/java/App.java": (
                "import jakarta.persistence.Entity;\n"
                "import jakarta.validation.Valid;\n"
                "import javax.annotation.processing.Processor;\n"
                "// import javax.xml.bind.JAXBContext;\n"
                "/* sun.misc.BASE64Encoder */\n"
                "public class App { String s = \"ok\"; }\n"
            ),
            "Dockerfile": "FROM eclipse-temurin:21-jre\nENTRYPOINT [\"java\", \"-XX:MaxRAMPercentage=75.0\", \"-jar\", \"app.jar\"]\n",
            "src/main/resources/application.properties": "server.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n",
            "start.sh": "#!/bin/sh\n# old: -XX:+UseConcMarkSweepGC\nexec java -Xlog:gc* -jar app.jar\n",
        })
        try:
            report = run_json(repo.dir)
            self.assertEqual(report["findings"], [], json.dumps(report["findings"], indent=2))
        finally:
            repo.cleanup()

    def test_weak_digest_outside_security_context_is_ignored(self):
        repo = TempRepo({"config.conf": "cache.key.label = MD5-style name, not a digest call\n"})
        try:
            self.assertEqual(run_json(repo.dir)["findings"], [])
        finally:
            repo.cleanup()


class ContainerMemoryTest(unittest.TestCase):
    def test_dockerfile_without_heap_sizing_is_info(self):
        repo = TempRepo({"Dockerfile": "FROM eclipse-temurin:21-jre\nCMD [\"java\", \"-jar\", \"app.jar\"]\n"})
        try:
            self.assertIn("container-memory", rules(run_json(repo.dir), "jvm-flags", "INFO"))
        finally:
            repo.cleanup()


class GradleFixtureTest(unittest.TestCase):
    def test_gradle_versions_detected(self):
        repo = TempRepo({
            "build.gradle": (
                "plugins {\n"
                "    id 'org.springframework.boot' version '2.6.6'\n"
                "}\n"
                "java {\n"
                "    sourceCompatibility = JavaVersion.VERSION_1_8\n"
                "}\n"
                "dependencies {\n"
                "    compileOnly 'org.projectlombok:lombok:1.18.20'\n"
                "    implementation 'javax.xml.bind:jaxb-api:2.3.1'\n"
                "}\n"
            ),
        })
        try:
            report = run_json(repo.dir)
            found = rules(report)
            self.assertIn("java-version", found)
            self.assertIn("spring-boot-version", found)
            self.assertIn("lombok", found)
            self.assertNotIn("jaxb", found)  # replacement dependency coordinate
        finally:
            repo.cleanup()


class HelperTest(unittest.TestCase):
    def test_version_compare(self):
        self.assertTrue(audit.version_lt("1.18.16", "1.18.30"))
        self.assertFalse(audit.version_lt("1.18.30", "1.18.30"))
        self.assertFalse(audit.version_lt("3.13.0", "3.11.0"))
        self.assertTrue(audit.version_lt("2.3.12.RELEASE", "2.5"))
        self.assertFalse(audit.version_lt("0.8.11", "0.8.11"))

    def test_comment_stripping_keeps_lines(self):
        text = "a; // javax.xml.bind\n/* x\n javax.xml.ws */\nb;\n"
        stripped = audit.strip_c_comments(text)
        self.assertEqual(stripped.count("\n"), text.count("\n"))
        self.assertNotIn("javax", stripped)
        self.assertIn("b;", stripped)


if __name__ == "__main__":
    unittest.main()
