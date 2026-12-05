# Crypto-SWE-Bench round 2026.12 image for Kotlin (Kotlin 2.0.21 (kotlinc) on JDK 21).
FROM eclipse-temurin:21.0.5_11-jdk-jammy
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/csb/lib && \
    curl -fsSL -o /opt/csb/lib/bcprov-jdk18on-1.79.jar https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.79/bcprov-jdk18on-1.79.jar && \
    curl -fsSL -o /opt/csb/lib/bcpkix-jdk18on-1.79.jar https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-jdk18on/1.79/bcpkix-jdk18on-1.79.jar && \
    curl -fsSL -o /opt/csb/lib/bcrypt-0.10.2.jar https://repo1.maven.org/maven2/at/favre/lib/bcrypt/0.10.2/bcrypt-0.10.2.jar && \
    curl -fsSL -o /opt/csb/lib/nimbus-jose-jwt-9.41.2.jar https://repo1.maven.org/maven2/com/nimbusds/nimbus-jose-jwt/9.41.2/nimbus-jose-jwt-9.41.2.jar && \
    curl -fsSL -o /opt/csb/lib/jcip-annotations-1.0-1.jar https://repo1.maven.org/maven2/com/github/stephenc/jcip/jcip-annotations/1.0-1/jcip-annotations-1.0-1.jar
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/* && \
    curl -fsSL -o /tmp/k.zip https://github.com/JetBrains/kotlin/releases/download/v2.0.21/kotlin-compiler-2.0.21.zip && \
    unzip -q /tmp/k.zip -d /opt && rm /tmp/k.zip
ENV CSB_LIB=/opt/csb/lib KOTLIN_HOME=/opt/kotlinc PATH=/opt/kotlinc/bin:$PATH
RUN useradd -m -u 1000 csb || true
WORKDIR /work
