#### 0. org.apache.cxf__cxf-rt-rs-service-description-common-openapi__3.5.8 — D1 — `com.sun.xml.messaging.saaj:saaj-impl`
- ref: 1.5.3 (runtime); pub: None / None
- tree: com.sun.xml.messaging.saaj:saaj-impl:1.5.3 (runtime)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.11; goal: makeBom

#### 1. org.apache.avro__avro-tools__1.11.2 — D1 — `org.jline:jline-reader`
- ref: 3.9.0 (shaded); pub: None / None
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.9; goal: makeBom

#### 2. org.opendaylight.jsonrpc__odl-jsonrpc-all__1.14.2 — D1 — `com.guicedee.services:javax.inject`
- ref: 1.0.20.2 (provided); pub: None / None
- tree: org.opendaylight.odlparent:features-test:12.0.7 (test) -> com.guicedee.services:javax.inject:1.0.20.2 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.9; goal: makeBom

#### 3. org.apache.orc__orc-examples__1.7.8 — D1 — `io.netty:netty-resolver-dns-classes-macos`
- ref: 4.1.77.Final (compile); pub: None / None
- tree: org.apache.hadoop:hadoop-hdfs:3.3.4 (compile) -> io.netty:netty-all:4.1.77.Final (compile) -> io.netty:netty-resolver-dns-classes-macos:4.1.77.Final (compile)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 4. org.apache.groovy__groovy-all__5.0.0-alpha-9 — D1 — `org.apache.groovy:groovy-cli-picocli`
- ref: 5.0.0-alpha-9 (compile); pub: None / None
- tree: org.apache.groovy:groovy-cli-picocli:5.0.0-alpha-9 (compile)
- released POM names artifactId: True; env profiles: -; tool: cyclonedx-gradle-plugin 1.8.2; goal: None

#### 5. org.apache.groovy__groovy-all__5.0.0-alpha-9 — D1 — `org.apache.groovy:groovy-groovydoc`
- ref: 5.0.0-alpha-9 (compile); pub: None / None
- tree: org.apache.groovy:groovy-groovydoc:5.0.0-alpha-9 (compile)
- released POM names artifactId: True; env profiles: -; tool: cyclonedx-gradle-plugin 1.8.2; goal: None

#### 6. com.buschmais.jqassistant.plugin__xml__2.4.0-M1 — D1 — `com.buschmais.xo:xo.impl`
- ref: 2.2.7 (runtime); pub: None / None
- tree: com.buschmais.jqassistant.core:test:2.4.0-M1 (test) -> com.buschmais.jqassistant.core:runtime:2.4.0-M1 (test) -> com.buschmais.jqassistant.core:scanner:2.4.0-M1 (provided) -> com.buschmais.jqassistant.core:store:2.4.0-M1 (provided) -> com.buschmais.xo:xo.impl:2.2.7 (runtime)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 7. org.apache.orc__orc-examples__1.7.8 — D2-group|D3-wrong — `org.ow2.asm:asm`
- ref: 9.1 (compile); pub: pkg:maven/asm/asm@3.1?type=jar / 3.1
- tree: org.apache.hadoop:hadoop-common:3.3.4 (compile) -> org.apache.hadoop:hadoop-auth:3.3.4 (compile) -> net.minidev:json-smart:2.4.7 (compile) -> net.minidev:accessors-smart:2.4.7 (compile) -> org.ow2.asm:asm:9.1 (compile)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 8. org.apache.parquet__parquet-hadoop__1.15.1 — D3-wrong — `com.fasterxml.jackson.core:jackson-core`
- ref: 2.12.7 (provided); pub: pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.1?type=jar / 2.18.1
- tree: org.apache.hadoop:hadoop-common:3.3.6 (provided) -> com.fasterxml.jackson.core:jackson-databind:2.12.7.1 (provided) -> com.fasterxml.jackson.core:jackson-core:2.12.7 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 9. org.apache.hbase__hbase-rsgroup__2.5.10-hadoop3 — D3-wrong — `io.netty:netty-handler`
- ref: 4.1.105.Final (compile); pub: pkg:maven/io.netty/netty-handler@4.1.100.Final?type=jar / 4.1.100.Final
- tree: org.apache.zookeeper:zookeeper:3.8.4 (compile) -> io.netty:netty-handler:4.1.105.Final (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.10; goal: makeBom

#### 10. org.apache.orc__orc-examples__1.7.8 — D3-wrong — `commons-net:commons-net`
- ref: 3.6 (compile); pub: pkg:maven/commons-net/commons-net@3.1?type=jar / 3.1
- tree: org.apache.hadoop:hadoop-common:3.3.4 (compile) -> commons-net:commons-net:3.6 (compile)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 11. org.apache.hbase__hbase-metrics-api__2.5.6-hadoop3 — D3-wrong — `org.apache.curator:curator-framework`
- ref: 2.13.0 (compile); pub: pkg:maven/org.apache.curator/curator-framework@4.2.0?type=jar / 4.2.0
- tree: org.apache.hbase:hbase-common:2.5.6-hadoop3 (compile) -> org.apache.hadoop:hadoop-common:3.2.4 (compile) -> org.apache.hadoop:hadoop-auth:3.2.4 (compile) -> org.apache.curator:curator-framework:2.13.0 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 12. org.apache.hbase__hbase-metrics-api__2.5.6-hadoop3 — D3-wrong — `org.apache.commons:commons-math3`
- ref: 3.1.1 (compile); pub: pkg:maven/org.apache.commons/commons-math3@3.6.1?type=jar / 3.6.1
- tree: org.apache.hbase:hbase-common:2.5.6-hadoop3 (compile) -> org.apache.hadoop:hadoop-common:3.2.4 (compile) -> org.apache.commons:commons-math3:3.1.1 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 13. org.apache.orc__orc-examples__1.7.8 — D3-wrong — `org.apache.hadoop:hadoop-auth`
- ref: 3.3.4 (compile); pub: pkg:maven/org.apache.hadoop/hadoop-auth@2.2.0?type=jar / 2.2.0
- tree: org.apache.hadoop:hadoop-common:3.3.4 (compile) -> org.apache.hadoop:hadoop-auth:3.3.4 (compile)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 14. org.apache.orc__orc-examples__1.7.8 — D3-wrong — `com.jcraft:jsch`
- ref: 0.1.55 (compile); pub: pkg:maven/com.jcraft/jsch@0.1.42?type=jar / 0.1.42
- tree: org.apache.hadoop:hadoop-common:3.3.4 (compile) -> com.jcraft:jsch:0.1.55 (compile)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 15. com.hack23.cia__cia-dist-deb__2022.9.17 — X-other — `org.apache.commons:commons-configuration2`
- ref: nan (nan); pub: pkg:maven/org.apache.commons/commons-configuration2@2.8?type=jar / 2.8
- tree: (not in tree)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 16. org.opendaylight.netconf__shaded-exificient__7.0.5 — X-other — `com.sun.activation:jakarta.activation`
- ref: nan (nan); pub: pkg:maven/com.sun.activation/jakarta.activation@1.2.2?type=jar / 1.2.2
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 17. org.apache.parquet__parquet-hadoop__1.15.1 — X-other — `jakarta.annotation:jakarta.annotation-api`
- ref: nan (nan); pub: pkg:maven/jakarta.annotation/jakarta.annotation-api@2.1.1?type=jar / 2.1.1
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 18. org.graylog2__graylog2-server__6.0.0 — X-other — `com.fasterxml.jackson.datatype:jackson-datatype-jsr310`
- ref: nan (nan); pub: pkg:maven/com.fasterxml.jackson.datatype/jackson-datatype-jsr310@2.17.0?type=jar / 2.17.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 19. io.telicent.smart-caches.graph__scg-server__0.80.0 — X-other — `org.apache.thrift:libthrift`
- ref: nan (nan); pub: pkg:maven/org.apache.thrift/libthrift@0.20.0?type=jar / 0.20.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: cyclonedx-maven-plugin 2.8.1; goal: makeBom

#### 20. com.flowlogix.depchain__depchain__19 — X-other — `com.github.docker-java:docker-java-transport-zerodep`
- ref: nan (nan); pub: pkg:maven/com.github.docker-java/docker-java-transport-zerodep@3.4.0?type=jar / 3.4.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeAggregateBom

#### 21. io.dropwizard__dropwizard-client__2.1.4 — X-other — `org.jadira.usertype:usertype.spi`
- ref: nan (nan); pub: pkg:maven/org.jadira.usertype/usertype.spi@7.0.0.CR1?type=jar / 7.0.0.CR1
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 22. org.opendaylight.mdsal.binding.model.ietf__rfc8294__11.0.7 — X-scope — `org.eclipse.jdt:org.eclipse.jdt.annotation`
- ref: nan (nan); pub: pkg:maven/org.eclipse.jdt/org.eclipse.jdt.annotation@2.2.700?type=jar / 2.2.700
- tree: org.eclipse.jdt:org.eclipse.jdt.annotation:2.2.700 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin makeBom 2.7.5; goal: None

#### 23. org.apache.parquet__parquet-hadoop__1.18.2 — X-scope — `org.locationtech.jts:jts-core`
- ref: nan (nan); pub: pkg:maven/org.locationtech.jts/jts-core@1.20.0?type=jar / 1.20.0
- tree: org.locationtech.jts:jts-core:1.20.0 (test)
- released POM names artifactId: True; env profiles: -; tool: cyclonedx-maven-plugin 2.9.2; goal: makeBom

#### 24. io.dropwizard__dropwizard-client__2.1.4 — X-scope — `io.dropwizard:dropwizard-testing`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-testing@2.1.4?type=jar / 2.1.4
- tree: io.dropwizard:dropwizard-testing:2.1.4 (test)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 25. io.dropwizard__dropwizard-client__2.1.4 — X-scope — `org.apiguardian:apiguardian-api`
- ref: nan (nan); pub: pkg:maven/org.apiguardian/apiguardian-api@1.1.2?type=jar / 1.1.2
- tree: org.junit.jupiter:junit-jupiter-api:5.9.1 (test) -> org.apiguardian:apiguardian-api:1.1.2 (test)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 26. org.apache.parquet__parquet-protobuf__1.13.0 — X-scope — `org.codehaus.woodstox:stax2-api`
- ref: nan (nan); pub: pkg:maven/org.codehaus.woodstox/stax2-api@4.2.1?type=jar / 4.2.1
- tree: org.apache.hadoop:hadoop-common:3.2.3 (provided) -> org.codehaus.woodstox:stax2-api:4.2.1 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 27. tech.pantheon.triemap__triemap__1.3.1 — X-scope — `com.github.spotbugs:spotbugs-annotations`
- ref: nan (nan); pub: pkg:maven/com.github.spotbugs/spotbugs-annotations@4.7.3?type=jar / 4.7.3
- tree: com.github.spotbugs:spotbugs-annotations:4.7.3 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 28. org.apache.orc__orc-mapreduce__1.7.8 — X-scope — `javax.servlet:javax.servlet-api`
- ref: nan (nan); pub: pkg:maven/javax.servlet/javax.servlet-api@3.0.1?type=jar / 3.0.1
- tree: org.apache.hadoop:hadoop-common:3.3.4 (provided) -> javax.servlet:javax.servlet-api:3.1.0 (provided)
- released POM names artifactId: False; env profiles: jdk@parent,jdk@self; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 29. io.dropwizard__dropwizard-core__4.0.0-beta.3 — X-sibling — `io.dropwizard:dropwizard-json-logging`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-json-logging@4.0.0-beta.3?type=jar / 4.0.0-beta.3
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 30. io.dropwizard__dropwizard-bom__4.0.0-beta.3 — X-sibling — `io.dropwizard:dropwizard-views-mustache`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-views-mustache@4.0.0-beta.3?type=jar / 4.0.0-beta.3
- tree: (not in tree)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 31. io.dropwizard.metrics5__metrics-httpclient__5.0.0-rc14 — X-sibling — `io.dropwizard.metrics5:metrics-jakarta-servlet`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics5/metrics-jakarta-servlet@5.0.0-rc14?type=bundle / 5.0.0-rc14
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 32. io.dropwizard__dropwizard-core__4.0.0-beta.3 — X-sibling — `io.dropwizard:dropwizard-assets`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-assets@4.0.0-beta.3?type=jar / 4.0.0-beta.3
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 33. io.dropwizard.metrics__metrics-jakarta-servlets__4.2.12 — X-sibling — `io.dropwizard.metrics:metrics-caffeine3`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics/metrics-caffeine3@4.2.12?type=bundle / 4.2.12
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 34. io.dropwizard.metrics__metrics-jakarta-servlets__4.2.12 — X-sibling — `io.dropwizard.metrics:metrics-caffeine`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics/metrics-caffeine@4.2.12?type=bundle / 4.2.12
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 35. io.dropwizard__dropwizard-bom__4.0.0-beta.3 — X-sibling — `io.dropwizard:dropwizard-configuration`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-configuration@4.0.0-beta.3?type=jar / 4.0.0-beta.3
- tree: (not in tree)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 36. org.opendaylight.daexim__odl-daexim-all__1.13.1 — X-variant — `org.opendaylight.aaa:aaa-shiro`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.aaa/aaa-shiro@0.17.8?classifier=aaa-datastore-config&type=xml / 0.17.8
- tree: org.opendaylight.netconf:odl-restconf:5.0.6 (compile) -> org.opendaylight.netconf:odl-restconf-nb:5.0.6 (compile) -> org.opendaylight.netconf:odl-restconf-common:5.0.6 (compile) -> org.opendaylight.aaa:odl-aaa-shiro:0.17.8 (compile) -> org.opendaylight.aaa:aaa-shiro:0.17.8 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin makeBom 2.7.5; goal: None

#### 37. org.opendaylight.transportpce__features-transportpce__7.0.0 — X-variant — `org.opendaylight.transportpce:transportpce-inventory`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.transportpce/transportpce-inventory@7.0.0?classifier=datasource&type=cfg / 7.0.0
- tree: org.opendaylight.transportpce:odl-transportpce-inventory:7.0.0 (compile) -> org.opendaylight.transportpce:transportpce-inventory:7.0.0 (compile)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin makeBom 2.7.5; goal: None

#### 38. org.apache.skywalking__server-starter__10.0.1 — X-variant — `io.netty:netty-tcnative-boringssl-static`
- ref: nan (nan); pub: pkg:maven/io.netty/netty-tcnative-boringssl-static@2.0.65.Final?classifier=osx-aarch_64&type=jar / 2.0.65.Final
- tree: org.apache.skywalking:server-core:10.0.1 (compile) -> org.apache.skywalking:library-server:10.0.1 (compile) -> com.linecorp.armeria:armeria:1.27.3 (compile) -> io.netty:netty-tcnative-boringssl-static:2.0.65.Final (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 39. org.opendaylight.integration__odl-integration-compatible-with-all__0.20.1 — X-variant — `org.opendaylight.transportpce:transportpce-inventory`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.transportpce/transportpce-inventory@9.1.2?classifier=config&type=cfg / 9.1.2
- tree: org.opendaylight.transportpce:odl-transportpce-inventory:9.1.2 (compile) -> org.opendaylight.transportpce:transportpce-inventory:9.1.2 (compile)
- released POM names artifactId: True; env profiles: activeByDefault@self; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 40. org.opendaylight.netconf__odl-restconf-openapi__6.0.8 — X-variant — `org.opendaylight.aaa:aaa-shiro`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.aaa/aaa-shiro@0.18.6?classifier=aaa-app-config&type=xml / 0.18.6
- tree: org.opendaylight.netconf:odl-restconf:6.0.8 (compile) -> org.opendaylight.netconf:odl-restconf-nb:6.0.8 (compile) -> org.opendaylight.netconf:odl-restconf-common:6.0.8 (compile) -> org.opendaylight.aaa:odl-aaa-shiro:0.18.6 (compile) -> org.opendaylight.aaa:aaa-shiro:0.18.6 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 41. org.opendaylight.integration__features-test__0.19.2 — X-variant — `org.opendaylight.transportpce:transportpce-olm`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.transportpce/transportpce-olm@8.2.0?classifier=config&type=cfg / 8.2.0
- tree: org.opendaylight.integration:odl-integration-compatible-with-all:0.19.2 (compile) -> org.opendaylight.transportpce:odl-transportpce:8.2.0 (compile) -> org.opendaylight.transportpce:transportpce-olm:8.2.0 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.10; goal: makeBom

#### 42. io.dropwizard.metrics5__metrics-jdbi__5.0.0-rc15 — X-variant — `io.dropwizard.metrics5:metrics-core`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics5/metrics-core@5.0.0-rc15?type=jar / 5.0.0-rc15
- tree: io.dropwizard.metrics5:metrics-core:5.0.0-rc15 (compile)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 43. org.apache.orc__orc-shims__1.7.10 — X-other — `org.apache.htrace:htrace-core`
- ref: nan (nan); pub: pkg:maven/org.apache.htrace/htrace-core@3.1.0-incubating?type=jar / 3.1.0-incubating
- tree: (not in tree)
- released POM names artifactId: False; env profiles: jdk@parent,jdk@self; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 44. com.hack23.cia__cia-dist-deb__2022.9.17 — X-other — `org.junit.platform:junit-platform-engine`
- ref: nan (nan); pub: pkg:maven/org.junit.platform/junit-platform-engine@1.9.0?type=jar / 1.9.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 45. org.apache.parquet__parquet-hadoop__1.18.2 — X-scope — `org.apache.commons:commons-lang3`
- ref: nan (nan); pub: pkg:maven/org.apache.commons/commons-lang3@3.20.0?type=jar / 3.20.0
- tree: org.apache.commons:commons-lang3:3.20.0 (test)
- released POM names artifactId: True; env profiles: -; tool: cyclonedx-maven-plugin 2.9.2; goal: makeBom

#### 46. io.dropwizard.metrics__metrics-jmx__4.1.34 — X-other — `org.eclipse.jetty:jetty-http`
- ref: nan (nan); pub: pkg:maven/org.eclipse.jetty/jetty-http@9.4.49.v20220914?type=jar / 9.4.49.v20220914
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 47. org.janusgraph__example-hbase__1.0.1-20240816-102808.ab4d9e2 — X-other — `org.eclipse.jetty:jetty-alpn-openjdk8-client`
- ref: nan (nan); pub: pkg:maven/org.eclipse.jetty/jetty-alpn-openjdk8-client@9.4.53.v20231009?type=jar / 9.4.53.v20231009
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom

#### 48. io.dropwizard__dropwizard-client__2.1.4 — X-other — `io.dropwizard.metrics:metrics-caffeine`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics/metrics-caffeine@4.2.12?type=jar / 4.2.12
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 49. org.opendaylight.transportpce__odl-transportpce__6.1.0 — X-variant — `org.opendaylight.aaa:aaa-encrypt-service-impl`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.aaa/aaa-encrypt-service-impl@0.16.6?classifier=config&type=xml / 0.16.6
- tree: org.opendaylight.netconf:odl-netconf-connector:4.0.4 (compile) -> org.opendaylight.aaa:odl-aaa-encryption-service:0.16.6 (compile) -> org.opendaylight.aaa:aaa-encrypt-service-impl:0.16.6 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None
