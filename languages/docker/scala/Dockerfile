# Crypto-SWE-Bench round 2026.12 image for Scala (Scala 3.5.2 (scala-cli 1.5.4) on JDK 21).
FROM eclipse-temurin:21.0.5_11-jdk-jammy
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/csb/lib && \
    curl -fsSL -o /opt/csb/lib/bcprov-jdk18on-1.79.jar https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.79/bcprov-jdk18on-1.79.jar && \
    curl -fsSL -o /opt/csb/lib/bcpkix-jdk18on-1.79.jar https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-jdk18on/1.79/bcpkix-jdk18on-1.79.jar && \
    curl -fsSL -o /opt/csb/lib/bcrypt-0.10.2.jar https://repo1.maven.org/maven2/at/favre/lib/bcrypt/0.10.2/bcrypt-0.10.2.jar && \
    curl -fsSL -o /opt/csb/lib/nimbus-jose-jwt-9.41.2.jar https://repo1.maven.org/maven2/com/nimbusds/nimbus-jose-jwt/9.41.2/nimbus-jose-jwt-9.41.2.jar && \
    curl -fsSL -o /opt/csb/lib/jcip-annotations-1.0-1.jar https://repo1.maven.org/maven2/com/github/stephenc/jcip/jcip-annotations/1.0-1/jcip-annotations-1.0-1.jar
RUN curl -fsSL -o /tmp/s.tgz https://github.com/scala/scala3/releases/download/3.5.2/scala3-3.5.2.tar.gz && \
    mkdir -p /opt/scala && tar -xzf /tmp/s.tgz -C /opt/scala --strip-components=1 && rm /tmp/s.tgz
ENV CSB_LIB=/opt/csb/lib SCALA_LIB=/opt/scala/lib PATH=/opt/scala/bin:$PATH
RUN useradd -m -u 1000 csb || true
WORKDIR /work
