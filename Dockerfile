ARG PYTHON_BASE=python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b
FROM ${PYTHON_BASE}

LABEL org.opencontainers.image.title="0xMole"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/opt/0xmole

WORKDIR /opt/0xmole
COPY requirements.txt /tmp/requirements.txt
COPY vendor/wheels/ /tmp/wheels/
RUN echo "dd2810d22146b6d838acc5ec15602cb6b47920aa4e33015df3868eedfd20bab8  $(ls /tmp/wheels/*.whl)" | sha256sum -c - \
    && python -m pip install --no-index --find-links=/tmp/wheels --no-deps --no-cache-dir \
        --disable-pip-version-check -r /tmp/requirements.txt \
    && rm -r /tmp/wheels /tmp/requirements.txt
COPY oxmole ./oxmole

ENTRYPOINT ["python", "-m", "oxmole.runner"]
