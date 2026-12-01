# syntax=docker/dockerfile:1
ARG PYTHON_BASE=python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b
FROM golang:1.26.8-alpine AS go-review
WORKDIR /src/go_review
COPY go_review/go.mod go_review/go.sum ./
RUN go mod download
COPY go_review/cmd/ ./cmd/
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o /mole-review ./cmd/mole-review

FROM ${PYTHON_BASE} AS engine
COPY 参赛者初始Docker/requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/engine && /opt/engine/bin/pip install --no-cache-dir --disable-pip-version-check -r /tmp/requirements.txt
ADD https://codeload.github.com/wagga40/Zircolite/zip/ebfc85bb5fdff500081ce693760a7a5f9b46b609 /tmp/zircolite.zip
RUN python -m zipfile -e /tmp/zircolite.zip /tmp/source && \
    mkdir /opt/zircolite && cp -r /tmp/source/Zircolite-*/zircolite.py /tmp/source/Zircolite-*/zircolite /tmp/source/Zircolite-*/config /tmp/source/Zircolite-*/LICENSE /opt/zircolite/

FROM ${PYTHON_BASE}
WORKDIR /opt/contest
ARG MOLE_VERIFIED_TOKEN_LIMITS=0
ENV PYTHONPATH=/opt/contest PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONHASHSEED=0 \
    MOLE_VERIFIED_TOKEN_LIMITS=${MOLE_VERIFIED_TOKEN_LIMITS} \
    ZIRCOLITE_CMD="/opt/engine/bin/python /opt/zircolite/zircolite.py"
COPY --from=engine /opt/engine /opt/engine
COPY --from=engine /opt/zircolite /opt/zircolite
COPY --from=go-review /mole-review /opt/contest/bin/mole-review
COPY 参赛者初始Docker/submission_agent/ /opt/contest/submission_agent/
USER root
ENTRYPOINT ["python", "-m", "submission_agent.runner"]
