FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:7c0be462fbbc00d0ae42c413b263b489b335d05972181328ac1f7e4ccdf30403
COPY . $SRC/sigstore-kms-yckms
WORKDIR $SRC/sigstore-kms-yckms
COPY .clusterfuzzlite/build.sh $SRC/
ENV GOTOOLCHAIN=auto
