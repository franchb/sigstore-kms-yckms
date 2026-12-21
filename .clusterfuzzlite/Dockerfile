FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:5e5fd566fafbe569462e0d325e521bd090a339eb29550e7ad33b9667a80414d1
COPY . $SRC/sigstore-kms-yckms
WORKDIR $SRC/sigstore-kms-yckms
COPY .clusterfuzzlite/build.sh $SRC/
ENV GOTOOLCHAIN=auto
