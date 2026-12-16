# Pipeward container image: `docker run --rm -v "$PWD:/repo" pipeward scan . --format md`
# Base image pinned by digest (multi-arch index) so a re-tagged upstream image
# cannot change what is built; Dependabot (docker ecosystem) proposes updates.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

LABEL org.opencontainers.image.title="pipeward" \
      org.opencontainers.image.description="Static security analyzer for CI/CD pipeline definitions" \
      org.opencontainers.image.source="https://github.com/mk12002/pipeward" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir --disable-pip-version-check . \
    && useradd --create-home --uid 10001 scanner \
    && rm -rf /build

USER scanner
WORKDIR /repo
ENTRYPOINT ["pipeward"]
CMD ["scan", ".", "--format", "md", "--out", "/tmp/pipeward-report"]
