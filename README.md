# java-8-to-21-audit-toolkit

A static audit for Java repositories that are moving from Java 8 to JDK 17 or 21. It scans source files, Maven and Gradle build files, and runtime configuration (Dockerfiles, start scripts, CI files, YAML, properties), and writes a report grouped by severity with the file, line, why it matters on JDK 17/21, and what to change.

`audit.py` uses only the Python 3 standard library. There is nothing to install.

## Quickstart

```bash
git clone https://github.com/gihanep/java-8-to-21-audit-toolkit.git
cd java-8-to-21-audit-toolkit

# Try it on the bundled legacy sample
python3 audit.py sample-legacy-app

# Audit your own repository
python3 audit.py /path/to/your/repo

# JSON output, or write to a file
python3 audit.py /path/to/your/repo --format json
python3 audit.py /path/to/your/repo --output audit-report.md

# Also scan a built JAR for dependencies on JDK internal APIs (needs jdeps from a JDK)
mvn -f /path/to/your/repo/pom.xml -DskipTests package
python3 audit.py /path/to/your/repo --jar /path/to/your/repo/target/app.jar
```

`audit.sh` does the last step for you: it runs `audit.py` and, if `jdeps` is installed and the project has JARs in `target/` or `build/libs/`, passes them to `jdeps --jdk-internals`.

```bash
./audit.sh /path/to/your/repo
```

Requires Python 3.8 or newer. `jdeps` is optional and comes with any JDK (not a JRE).

## Sample output

From `python3 audit.py sample-legacy-app` (shortened):

```markdown
# Java 8 to 21 upgrade audit

- Target: sample-legacy-app
- Files scanned: 6
- Findings: 35

| Severity | Count | Meaning |
|---|---:|---|
| HIGH | 20 | Likely to break compilation, tests or startup on JDK 17/21 |
| MEDIUM | 9 | Build targets an old release, deprecated flags, unsupported versions, weak crypto |
| INFO | 6 | Planning information, such as the Spring Boot 3 namespace change |

## HIGH (20)

### Removed Java EE / CORBA modules and JDK internals

- **src/main/java/com/example/legacy/OrderXmlExporter.java:3** [jaxb]
  - Evidence: import javax.xml.bind.JAXBContext;
  - Why: JAXB (javax.xml.bind): JAXB was removed from the JDK in Java 11 (JEP 320). ...
  - Fix: Add jakarta.xml.bind:jakarta.xml.bind-api plus a runtime such as org.glassfish.jaxb:jaxb-runtime. ...

### JVM and GC flags

- **start.sh:5** [aggressive-opts]
  - Evidence: JAVA_OPTS="$JAVA_OPTS -XX:+AggressiveOpts -XX:+UseBiasedLocking -Xincgc"
  - Why: -XX:+AggressiveOpts was removed in JDK 11. An unrecognised VM option stops the JVM from starting.
  - Fix: Remove the flag.
```

On a real Spring Boot 2.7 project (the `before-boot2` module of the companion demo), the report stays quiet: 0 HIGH, 1 MEDIUM (Spring Boot 2.7 is the last 2.x line) and 6 INFO (Java 11 bytecode target, a clean 'jdeps --jdk-internals' result on the built JAR from 'audit.sh', and `javax.persistence`, `javax.validation`, `javax.servlet` usage counted per file for the later Spring Boot 3 move).

## What it checks

| Category | Looks at | Examples | Default severity |
|---|---|---|---|
| Removed Java EE / CORBA modules and JDK internals | `.java`, `pom.xml`, `build.gradle*` | `javax.xml.bind`, `javax.xml.ws`, `javax.jws`, `javax.activation`, `javax.annotation.*` (not `javax.annotation.processing`), `javax.transaction` (not `javax.transaction.xa`), CORBA, `sun.misc.BASE64Encoder/Decoder`, `sun.misc.Unsafe` | HIGH (Unsafe: MEDIUM) |
| Jakarta EE namespace (Spring Boot 3) | `.java` | `javax.persistence`, `javax.validation`, `javax.servlet`, `javax.mail`, `javax.jms`, `javax.ws.rs`, counted per file with a repo total | INFO |
| Java version, Spring Boot, plugins and bytecode libraries | `pom.xml`, `build.gradle*` | Java source/target/release 8 or 11, Spring Boot parent or plugin version, old `lombok`, `mockito`, `byte-buddy`, `asm`, `cglib`, `maven-compiler-plugin`, `maven-surefire-plugin`, `jacoco-maven-plugin` | HIGH / MEDIUM / INFO |
| JVM and GC flags | `Dockerfile*`, `*.sh`, `*.yml`, `*.yaml`, `*.conf`, `*.properties`, `Jenkinsfile*`, workflows | `-XX:+UseConcMarkSweepGC`, `-XX:+UseParNewGC`, CMS tuning, `-XX:MaxPermSize`, `-XX:PermSize`, `-XX:+AggressiveOpts`, `-XX:+UseBiasedLocking`, `-Xincgc`, legacy GC logging flags; container files without `-XX:MaxRAMPercentage` or `-Xmx` | HIGH / MEDIUM / INFO |
| TLS and crypto | Java code, configs, scripts | `SSLv3`, `TLSv1`, `TLSv1.0`, `TLSv1.1` (not `TLSv1.2`/`TLSv1.3`); `MD5` and `SHA-1` when the line is a security, TLS or digest context | HIGH / MEDIUM |
| JDK internal APIs | built JAR or classes directory, via `jdeps --jdk-internals` | classes that depend on `sun.misc.Unsafe` and other internal APIs | MEDIUM |

Comments are ignored, so commented-out imports and flags are not reported. Declaring a standalone replacement dependency such as `javax.xml.bind:jaxb-api` is reported as INFO, not as a problem.

### Severity

- **HIGH**: likely to break compilation, tests or startup on JDK 17/21.
- **MEDIUM**: works today but is deprecated, unsupported, or a known risk.
- **INFO**: planning information, for example how much code the Spring Boot 3 `jakarta.*` rename touches.

### Version thresholds

The build checks compare declared versions against the first releases known to support JDK 21:

| Artifact | Flagged below |
|---|---|
| lombok | 1.18.30 |
| mockito-core | 5.2.0 |
| byte-buddy, byte-buddy-agent | 1.14.5 |
| asm, asm-commons | 9.5 |
| cglib | 3.3.0 |
| maven-compiler-plugin | 3.11.0 |
| maven-surefire-plugin, maven-failsafe-plugin | 3.0.0 |
| jacoco-maven-plugin | 0.8.11 |

Versions managed by a parent POM or BOM and not written in your build file are not visible to a static scan. Use `mvn dependency:tree` or `./gradlew dependencies` to see the resolved versions.

## Limitations

- It is a text and XML scan, not a compiler. It finds known upgrade blockers; it does not prove that the project builds or runs on JDK 21. Always compile and run the tests on the target JDK.
- Transitive dependencies are not resolved.
- Behaviour changes that only show at runtime (locale data, reflection encapsulation in third-party libraries, serialization) need testing, not scanning.

## Upgrade checklist

[CHECKLIST.md](CHECKLIST.md) is a printable Java 8 to 21 production upgrade readiness checklist: inventory, fixing blockers, a safe rollout sequence (compile on JDK 21 with `--release 8`, test on 21, soak in staging, ship the 21 runtime, raise to `--release 21`, then Spring Boot 2 to 3), runtime and operations checks, and a rollback plan.

## Companion repo

[spring-boot-2-to-3-migration-demo](https://github.com/gihanep/spring-boot-2-to-3-migration-demo): the same Spring Boot service before and after the 2.7 to 3.3 migration, with the breaking changes explained.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests cover every detector category against `sample-legacy-app`, a clean modern fixture, a Gradle fixture, the CLI options, the shell wrapper and the `jdeps` integration (skipped if the JDK tools are missing).

## Repository layout

```
audit.py              the audit (Python 3 standard library only)
audit.sh              wrapper that also runs jdeps on built JARs when available
CHECKLIST.md          Java 8 to 21 production upgrade readiness checklist
sample-legacy-app/    deliberately outdated Java 8 / Maven project to try the audit on
tests/test_audit.py   unit tests
```

## License

MIT, see [LICENSE](LICENSE).

---

Maintained by Gihan Pandigamage, Senior Technical Lead. Want a full human-led audit and step-by-step upgrade roadmap for a production Java codebase? [Java Legacy System Audit & Upgrade Plan on Upwork](https://www.upwork.com/services/product/development-it-java-legacy-system-audit-upgrade-plan-java-8-to-17-21-spring-boot-3-2129599496047001418).
