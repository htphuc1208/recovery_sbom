#### 0. org.apache.groovy__groovy-all__5.0.0-alpha-9 — D1 — `org.ow2.asm:asm`
- ref: 9.7 (compile); pub: None / None
- tree: org.apache.groovy:groovy-console:5.0.0-alpha-9 (compile) -> org.ow2.asm:asm-util:9.7 (compile) -> org.ow2.asm:asm:9.7 (compile)
- released POM names artifactId: False; env profiles: -; tool: cyclonedx-gradle-plugin 1.8.2; goal: None

#### 1. org.apache.orc__orc-shims__1.7.10 — D1 — `io.netty:netty-handler-proxy`
- ref: 4.1.77.Final (provided); pub: None / None
- tree: org.apache.hadoop:hadoop-hdfs:3.3.4 (provided) -> io.netty:netty-all:4.1.77.Final (provided) -> io.netty:netty-handler-proxy:4.1.77.Final (provided)
- released POM names artifactId: False; env profiles: jdk@parent,jdk@self; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 2. org.apache.orc__orc-shims__1.7.10 — D1 — `io.netty:netty-codec-socks`
- ref: 4.1.77.Final (provided); pub: None / None
- tree: org.apache.hadoop:hadoop-hdfs:3.3.4 (provided) -> io.netty:netty-all:4.1.77.Final (provided) -> io.netty:netty-codec-socks:4.1.77.Final (provided)
- released POM names artifactId: False; env profiles: jdk@parent,jdk@self; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 3. org.apache.orc__orc-shims__1.7.10 — D1 — `org.eclipse.jetty:jetty-xml`
- ref: 9.4.43.v20210629 (provided); pub: None / None
- tree: org.apache.hadoop:hadoop-common:3.3.4 (provided) -> org.eclipse.jetty:jetty-webapp:9.4.43.v20210629 (provided) -> org.eclipse.jetty:jetty-xml:9.4.43.v20210629 (provided)
- released POM names artifactId: False; env profiles: jdk@parent,jdk@self; tool: CycloneDX Maven plugin makeBom compile+provided+runtime+system 2.7.6; goal: None

#### 4. org.apache.groovy__groovy-all__5.0.0-alpha-9 — D1 — `org.junit.jupiter:junit-jupiter-api`
- ref: 5.10.2 (compile); pub: None / None
- tree: org.apache.groovy:groovy-test-junit5:5.0.0-alpha-9 (compile) -> org.junit.jupiter:junit-jupiter-api:5.10.2 (compile)
- released POM names artifactId: False; env profiles: -; tool: cyclonedx-gradle-plugin 1.8.2; goal: None

#### 5. de.bund.bva.isyfact__isy-web__6.0.2 — D3-wrong — `commons-validator:commons-validator`
- ref: 1.3.1 (compile); pub: pkg:maven/commons-validator/commons-validator@1.7?type=jar / 1.7
- tree: org.apache.myfaces.tomahawk:tomahawk20:1.1.14 (compile) -> commons-validator:commons-validator:1.3.1 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.11; goal: makeBom

#### 6. ru.vyarus.guicey__guicey-server-pages__5.10.2 — D3-wrong — `jakarta.activation:jakarta.activation-api`
- ref: 1.2.1 (compile); pub: pkg:maven/jakarta.activation/jakarta.activation-api@1.2.2?type=jar / 1.2.2
- tree: io.dropwizard:dropwizard-views:2.1.12 (compile) -> io.dropwizard:dropwizard-jersey:2.1.12 (compile) -> com.fasterxml.jackson.jaxrs:jackson-jaxrs-json-provider:2.13.5 (compile) -> com.fasterxml.jackson.module:jackson-module-jaxb-annotations:2.13.5 (compile) -> jakarta.activation:jakarta.activation-api:1.2.1 (compile)
- released POM names artifactId: False; env profiles: -; tool: cyclonedx-gradle-plugin 1.8.2; goal: None

#### 7. dev.openfeature.contrib.providers__go-feature-flag__0.2.18 — D3-wrong — `org.projectlombok:lombok`
- ref: 1.18.24 (provided); pub: pkg:maven/org.projectlombok/lombok@1.18.30?type=jar / 1.18.30
- tree: org.projectlombok:lombok:1.18.24 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.10; goal: makeBom

#### 8. ru.vyarus.guicey__guicey-server-pages__5.10.2 — D3-wrong — `org.apache.commons:commons-lang3`
- ref: 3.13.0 (compile); pub: pkg:maven/org.apache.commons/commons-lang3@3.14.0?type=jar / 3.14.0
- tree: ru.vyarus:dropwizard-guicey:5.10.2 (compile) -> io.dropwizard:dropwizard-core:2.1.12 (compile) -> io.dropwizard:dropwizard-configuration:2.1.12 (compile) -> org.apache.commons:commons-text:1.11.0 (compile) -> org.apache.commons:commons-lang3:3.13.0 (compile)
- released POM names artifactId: False; env profiles: -; tool: cyclonedx-gradle-plugin 1.8.2; goal: None

#### 9. de.bund.bva.isyfact__isy-web__6.0.2 — D3-wrong — `commons-beanutils:commons-beanutils`
- ref: 1.7.0 (compile); pub: pkg:maven/commons-beanutils/commons-beanutils@1.9.4?type=jar / 1.9.4
- tree: org.apache.myfaces.tomahawk:tomahawk20:1.1.14 (compile) -> commons-validator:commons-validator:1.3.1 (compile) -> commons-beanutils:commons-beanutils:1.7.0 (compile)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin 2.7.11; goal: makeBom

#### 10. io.dropwizard.metrics__metrics-jakarta-servlets__4.2.12 — X-other — `org.glassfish.jersey.core:jersey-common`
- ref: nan (nan); pub: pkg:maven/org.glassfish.jersey.core/jersey-common@2.36?type=jar / 2.36
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 11. io.dropwizard__dropwizard-bom__4.0.0-beta.3 — X-other — `org.liquibase:liquibase-core`
- ref: nan (nan); pub: pkg:maven/org.liquibase/liquibase-core@4.17.0?type=jar / 4.17.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 12. us.springett__alpine-common__2.0.0 — X-other — `org.glassfish.hk2:hk2-locator`
- ref: nan (nan); pub: pkg:maven/org.glassfish.hk2/hk2-locator@2.6.1?type=jar / 2.6.1
- tree: (not in tree)
- released POM names artifactId: False; env profiles: property@parent; tool: CycloneDX Maven plugin 2.6.2; goal: None

#### 13. org.opendaylight.daexim__daexim-test-model__1.14.1 — X-other — `org.checkerframework:checker-qual`
- ref: nan (nan); pub: pkg:maven/org.checkerframework/checker-qual@3.39.0?type=jar / 3.39.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: file@parent; tool: CycloneDX Maven plugin 2.7.9; goal: makeBom

#### 14. com.hack23.cia__cia-dist-deb__2022.9.17 — X-other — `org.apache.logging.log4j:log4j-api`
- ref: nan (nan); pub: pkg:maven/org.apache.logging.log4j/log4j-api@2.19.0?type=jar / 2.19.0
- tree: (not in tree)
- released POM names artifactId: False; env profiles: jdk@parent; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 15. org.opendaylight.lispflowmapping__odl-lispflowmapping-inmemorydb__1.15.0 — X-scope — `org.osgi:osgi.core`
- ref: nan (nan); pub: pkg:maven/org.osgi/osgi.core@7.0.0?type=jar / 7.0.0
- tree: org.opendaylight.odlparent:features-test:10.0.0 (test) -> org.opendaylight.odlparent:opendaylight-karaf-empty:10.0.0 (test) -> org.apache.karaf.features:framework:4.3.6 (test) -> org.ops4j.pax.logging:pax-logging-api:2.0.14 (test) -> org.osgi:osgi.core:7.0.0 (provided)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.5.3; goal: None

#### 16. org.opendaylight.jsonrpc__odl-jsonrpc-all__1.14.2 — X-scope — `org.checkerframework:checker-qual`
- ref: nan (nan); pub: pkg:maven/org.checkerframework/checker-qual@3.36.0?type=jar / 3.36.0
- tree: org.opendaylight.odlparent:features-test:12.0.7 (test) -> com.google.guava:guava:31.1-jre (compile) -> org.checkerframework:checker-qual:3.36.0 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.9; goal: makeBom

#### 17. org.apache.orc__orc-mapreduce__1.7.8 — X-scope — `org.apache.hadoop:hadoop-auth`
- ref: nan (nan); pub: pkg:maven/org.apache.hadoop/hadoop-auth@2.2.0?type=jar / 2.2.0
- tree: org.apache.hadoop:hadoop-common:3.3.4 (provided) -> org.apache.hadoop:hadoop-auth:3.3.4 (provided)
- released POM names artifactId: False; env profiles: jdk@parent,jdk@self; tool: CycloneDX Maven plugin 2.7.4; goal: None

#### 18. io.dropwizard.metrics__metrics-jakarta-servlets__4.2.12 — X-scope — `org.eclipse.jetty:jetty-server`
- ref: nan (nan); pub: pkg:maven/org.eclipse.jetty/jetty-server@10.0.11?type=jar / 10.0.11
- tree: org.eclipse.jetty:jetty-server:11.0.11 (test)
- released POM names artifactId: True; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 19. org.opendaylight.transportpce__odl-transportpce__6.1.0 — X-scope — `org.apache.karaf.features:standard`
- ref: nan (nan); pub: pkg:maven/org.apache.karaf.features/standard@4.4.2?classifier=features&type=xml / 4.4.2
- tree: org.opendaylight.odlparent:features-test:11.0.3 (test) -> org.apache.karaf.features:standard:4.4.2 (runtime)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 20. io.dropwizard__dropwizard-client__2.1.4 — X-sibling — `io.dropwizard:dropwizard-forms`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-forms@2.1.4?type=jar / 2.1.4
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 21. io.dropwizard.metrics5__metrics-jdbi__5.0.0-rc15 — X-sibling — `io.dropwizard.metrics5:metrics-httpclient`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics5/metrics-httpclient@5.0.0-rc15?type=bundle / 5.0.0-rc15
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 22. io.dropwizard.metrics__metrics-jmx__4.1.34 — X-sibling — `io.dropwizard.metrics:metrics-httpasyncclient`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics/metrics-httpasyncclient@4.1.34?type=bundle / 4.1.34
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 23. io.dropwizard.metrics__metrics-jetty9__4.1.35 — X-sibling — `io.dropwizard.metrics:metrics-logback`
- ref: nan (nan); pub: pkg:maven/io.dropwizard.metrics/metrics-logback@4.1.35?type=bundle / 4.1.35
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.3; goal: None

#### 24. io.dropwizard__dropwizard-client__2.1.4 — X-sibling — `io.dropwizard:dropwizard-views-mustache`
- ref: nan (nan); pub: pkg:maven/io.dropwizard/dropwizard-views-mustache@2.1.4?type=jar / 2.1.4
- tree: (not in tree)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.2; goal: None

#### 25. org.opendaylight.daexim__odl-daexim-all__1.13.1 — X-variant — `org.opendaylight.daexim:daexim-impl`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.daexim/daexim-impl@1.13.1?type=cfg / 1.13.1
- tree: org.opendaylight.daexim:odl-daexim:1.13.1 (compile) -> org.opendaylight.daexim:daexim-impl:1.13.1 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin makeBom 2.7.5; goal: None

#### 26. org.opendaylight.integration__features-test__0.19.2 — X-variant — `org.opendaylight.daexim:daexim-impl`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.daexim/daexim-impl@1.14.2?type=cfg / 1.14.2
- tree: org.opendaylight.integration:odl-integration-compatible-with-all:0.19.2 (compile) -> org.opendaylight.daexim:odl-daexim-all:1.14.2 (compile) -> org.opendaylight.daexim:odl-daexim:1.14.2 (compile) -> org.opendaylight.daexim:daexim-impl:1.14.2 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.10; goal: makeBom

#### 27. org.opendaylight.integration__features-test__0.19.2 — X-variant — `org.opendaylight.controller:sal-clustering-config`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.controller/sal-clustering-config@8.0.4?classifier=moduleconf&type=xml / 8.0.4
- tree: org.opendaylight.integration:odl-integration-all:0.19.2 (compile) -> org.opendaylight.serviceutils:odl-serviceutils-tools:0.12.2 (compile) -> org.opendaylight.controller:odl-mdsal-broker:8.0.4 (compile) -> org.opendaylight.controller:odl-mdsal-distributed-datastore:8.0.4 (compile) -> org.opendaylight.controller:sal-clustering-config:8.0.4 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.10; goal: makeBom

#### 28. org.opendaylight.openflowplugin__odl-openflowplugin-eric-extensions__0.15.1 — X-variant — `org.opendaylight.controller:sal-clustering-config`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.controller/sal-clustering-config@6.0.5?classifier=factoryakkaconf&type=xml / 6.0.5
- tree: org.opendaylight.openflowplugin:odl-openflowplugin-southbound:0.15.1 (compile) -> org.opendaylight.controller:odl-mdsal-broker:6.0.5 (compile) -> org.opendaylight.controller:odl-mdsal-distributed-datastore:6.0.5 (compile) -> org.opendaylight.controller:sal-clustering-config:6.0.5 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.7.1; goal: None

#### 29. org.opendaylight.netconf__odl-restconf-openapi__6.0.8 — X-variant — `org.opendaylight.controller:sal-clustering-config`
- ref: nan (nan); pub: pkg:maven/org.opendaylight.controller/sal-clustering-config@8.0.6?classifier=moduleconf&type=xml / 8.0.6
- tree: org.opendaylight.netconf:odl-restconf:6.0.8 (compile) -> org.opendaylight.netconf:odl-restconf-nb:6.0.8 (compile) -> org.opendaylight.netconf:odl-restconf-common:6.0.8 (compile) -> org.opendaylight.controller:odl-mdsal-broker:8.0.6 (compile) -> org.opendaylight.controller:odl-mdsal-distributed-datastore:8.0.6 (compile) -> org.opendaylight.controller:sal-clustering-config:8.0.6 (compile)
- released POM names artifactId: False; env profiles: -; tool: CycloneDX Maven plugin 2.8.0; goal: makeBom
