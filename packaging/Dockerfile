# The release binary on an empty base with CA certificates (for qshift probe). Built by .github/workflows/image.yml.
FROM gcr.io/distroless/static-debian12
ARG TARGETARCH
COPY ${TARGETARCH}/qshift /usr/local/bin/qshift
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/qshift"]
CMD ["scan", "."]
