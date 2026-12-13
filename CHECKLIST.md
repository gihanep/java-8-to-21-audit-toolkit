# Java 8 to 21 Production Upgrade Readiness Checklist

A working list for moving a production Java 8 service to JDK 21 (or 17 as a stepping stone). Tick items as you go. The order matters more than the speed: change one thing at a time so that every failure has one likely cause.

Start with the static audit:

```bash
python3 audit.py /path/to/repo --output audit-report.md
```

## 1. Pre-audit inventory

- [ ] Record the current runtime: `java -version` on every environment (dev, CI, staging, production), including vendor (Temurin, Corretto, Oracle, Zulu) and update level.
- [ ] Record the build JDK separately from the runtime JDK. They are often different.
- [ ] Record the build tool and version: `mvn -v` or `./gradlew --version`. Maven 3.6.3+ and Gradle 8.5+ are safe choices for building on JDK 21.
- [ ] Record the framework versions: Spring Boot / Spring Framework, Hibernate, application server (Tomcat, WildFly, WebLogic), if any.
- [ ] List direct dependencies and export the full tree: `mvn dependency:tree -DoutputFile=deps.txt` or `./gradlew dependencies`.
- [ ] Find libraries that generate or rewrite bytecode: Lombok, Mockito, Byte Buddy, ASM, cglib, Javassist, MapStruct, annotation processors, JaCoCo, coverage and mocking agents.
- [ ] Find native or platform-specific pieces: JNI libraries, `System.loadLibrary`, Tomcat Native, compression libraries, embedded databases.
- [ ] Find uses of JDK internals: run `jdeps --jdk-internals` on the built JAR and on each third-party JAR (`python3 audit.py . --jar target/app.jar`).
- [ ] List container base images and their tags (`Dockerfile`, Helm charts, deployment manifests). Note images that bundle a JRE.
- [ ] Collect JVM options from every place they live: Dockerfiles, start scripts, `JAVA_OPTS`/`JAVA_TOOL_OPTIONS` in deployment config, application server `setenv.sh`, systemd units.
- [ ] List build and CI agents, and check which JDKs they can run.
- [ ] List integrations that use TLS: partner APIs, databases, message brokers, LDAP, SMTP, internal services with custom truststores.
- [ ] List observability agents: APM (Datadog, New Relic, Dynatrace, AppDynamics), OpenTelemetry Java agent, profilers, JMX exporters.
- [ ] Check test coverage of critical paths. Upgrades find missing tests; write characterisation tests for behaviour you cannot afford to change.

## 2. Fix blockers found by the audit

- [ ] Add standalone dependencies for APIs removed from the JDK in Java 11: JAXB, JAX-WS, JAF (`javax.activation`), JSR-250 (`javax.annotation`), JTA.
- [ ] Replace `sun.misc.BASE64Encoder`/`BASE64Decoder` with `java.util.Base64`.
- [ ] Upgrade bytecode libraries to versions that support JDK 21: Lombok 1.18.30+, Byte Buddy 1.14.5+, ASM 9.5+, Mockito 5.2+.
- [ ] Upgrade build plugins: maven-compiler-plugin 3.11+, maven-surefire-plugin 3.x, JaCoCo 0.8.11+.
- [ ] Remove or replace JVM flags that are removed or obsolete: CMS and ParNew, PermGen sizes, `-XX:+AggressiveOpts`, `-Xincgc`, biased locking, legacy GC logging flags.
- [ ] Remove TLS 1.0, TLS 1.1 and SSLv3 from protocol lists. Replace MD5/SHA-1 where they are used for signatures or passwords.
- [ ] If on Spring Boot older than 2.7, upgrade to 2.7.x before changing the JDK.
- [ ] Re-run the audit and confirm no HIGH findings remain.

## 3. Safe rollout sequence

Do these as separate changes, each with its own build, test run and release where possible.

1. [ ] **Compile on JDK 21, keep Java 8 bytecode.** Install JDK 21 on CI, set `<maven.compiler.release>8</maven.compiler.release>` (Gradle: `options.release = 8`). The artifact still runs on Java 8, so this step is low risk.
2. [ ] **Run the tests on JDK 21** while still targeting 8. Fix compilation errors, annotation processor failures and test failures caused by the newer compiler or libraries.
3. [ ] **Run the application on the JDK 21 runtime in a test environment**, using the Java 8 bytecode artifact. Exercise startup, scheduled jobs, integrations and batch work.
4. [ ] **Soak in staging** with production-like traffic for long enough to see memory trends, GC behaviour, connection pools and scheduled jobs across at least one full business cycle.
5. [ ] **Ship the JDK 21 runtime to production**, still with Java 8 bytecode. Keep the previous image available for rollback.
6. [ ] **Raise the bytecode level to 21** (`--release 21`) once the runtime is stable. This unlocks language features and is easy to revert.
7. [ ] **Upgrade Spring Boot 2.7 to 3.x** as a separate project if needed. This is where `javax.*` becomes `jakarta.*`, and it should not be mixed with the JDK change. See the companion repo [spring-boot-2-to-3-migration-demo](https://github.com/gihanep/spring-boot-2-to-3-migration-demo).

## 4. Runtime and operations checks

### Garbage collection and memory

- [ ] Decide on the collector. G1 is the default since JDK 9 and is a good starting point; consider generational ZGC (`-XX:+UseZGC -XX:+ZGenerational` on JDK 21) for low-pause workloads.
- [ ] Remove collector-specific tuning copied from Java 8 unless you have measurements that justify it.
- [ ] Enable GC logging with unified logging: `-Xlog:gc*:file=/var/log/gc.log:time,uptime,level,tags:filecount=5,filesize=10m`.
- [ ] Compare GC pause times, allocation rate and heap after GC before and after the change.

### Containers

- [ ] Confirm the container memory limit is set, and that the JVM sees it (`-XshowSettings:system` or JFR).
- [ ] Set heap size explicitly: `-XX:MaxRAMPercentage=70.0` is a reasonable start; leave room for metaspace, thread stacks, code cache and direct buffers.
- [ ] Check CPU limits. The JVM sizes GC and compiler threads from the detected CPU count; a low CPU limit can change behaviour.
- [ ] Update base images to a maintained JDK 21 image, and pin by digest or exact tag.
- [ ] Check that the image uses an architecture you deploy (amd64, arm64).

### TLS and integrations

- [ ] List endpoints that still require TLS 1.0/1.1 or old cipher suites. TLS 1.0 and 1.1 are disabled by default on current JDKs.
- [ ] Check truststores: certificates signed with SHA-1 or MD5, or small key sizes, are rejected by default.
- [ ] Test database, broker, LDAP and SMTP connections with TLS enabled in staging.
- [ ] Check hostname verification and custom `SSLSocketFactory`/`TrustManager` code.

### Reflection and encapsulation

- [ ] Watch logs for `WARNING: An illegal reflective access operation has occurred` or `InaccessibleObjectException`.
- [ ] Upgrade the library responsible where possible. Use `--add-opens` / `--add-exports` only as a documented, temporary bridge.

### Observability

- [ ] Check that APM agents (Datadog, New Relic, Dynatrace, AppDynamics) and the OpenTelemetry Java agent support JDK 21, and upgrade them before switching the runtime.
- [ ] Check JMX, metrics endpoints and log formats still work; GC log format changes with unified logging, so update any dashboards or parsers that read GC logs.
- [ ] Confirm health checks, readiness probes and alerting thresholds are still valid after startup-time or memory changes.

### Behaviour changes to test explicitly

- [ ] Locale and formatting: CLDR became the default locale data provider in JDK 9, which can change date, number and currency formatting.
- [ ] Default charset and file encodings in code that assumed platform defaults.
- [ ] Sorting stability assumptions, `HashMap` iteration order assumptions, and time zone data updates.
- [ ] Serialization compatibility if Java serialization is used across services or for persisted data.

## 5. Rollback plan

- [ ] Keep the previous container image (or artifact plus Java 8 runtime) deployable and tested.
- [ ] Keep the previous JVM options and deployment configuration in version control, tagged with the release.
- [ ] Define rollback triggers in advance: error rate, latency, memory growth, failed integrations, failed scheduled jobs.
- [ ] Make sure rollback does not require a database migration to be reversed. If the release includes schema changes, make them backward compatible.
- [ ] If bytecode was raised to 21, remember that a rollback to a Java 8 runtime also needs the artifact built for Java 8.
- [ ] Write down who decides on rollback and how the rollback is executed, and rehearse it once in staging.
- [ ] After rollback, keep logs, GC logs, heap dumps and thread dumps from the failed run for analysis.

## 6. After the upgrade

- [ ] Remove temporary flags (`--add-opens`, `IgnoreUnrecognizedVMOptions`) and old compatibility settings.
- [ ] Update developer setup docs and CI images to JDK 21.
- [ ] Record the versions you landed on (JDK vendor and update, build tool, Spring Boot, key libraries) for the next upgrade.
- [ ] Plan regular JDK update releases; staying current on patch releases is much cheaper than the next big jump.
