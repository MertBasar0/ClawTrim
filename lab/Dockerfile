FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN groupadd -g 1000 sandbox && useradd -u 1000 -g 1000 -d /sandbox sandbox && mkdir -p /sandbox /agent && chown -R 1000:1000 /sandbox /agent
WORKDIR /sandbox
USER sandbox
CMD ["sleep", "infinity"]
