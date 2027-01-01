# Build from a locally prepared toolchain, with --network=none and --pull=false.
ARG TOOLCHAIN=sealed-offline-toolchain:local
FROM ${TOOLCHAIN}
COPY . /src
WORKDIR /src
ENV HOME=/work PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C
USER 10001:10001
RUN --network=none cmake -S native -B /work/native -DCMAKE_BUILD_TYPE=Release \
    -DOPENSSL_USE_STATIC_LIBS=TRUE -DOPENSSL_INCLUDE_DIR=/opt/provider/include \
    -DOPENSSL_CRYPTO_LIBRARY=/opt/provider/lib/libcrypto.a \
    -DOPENSSL_SSL_LIBRARY=/opt/provider/lib/libssl.a -DSEALED_SQLCIPHER_DIR=/opt/vault-dep \
    -DSEALED_HTTP2=ON -DSEALED_HTTP3=ON -DSEALED_RESEARCH_MEDIA=ON \
    -DSEALED_REQUIRE_SOFTWARE_CODEC=ON -DSEALED_REQUIRE_P1_SESSION:BOOL=ON -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
    && cmake --build /work/native --parallel 3
CMD ["bash", ".oss-scanner/run.sh"]
