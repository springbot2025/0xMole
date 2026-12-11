IMAGE_NAME ?= 0xmole:local
TARGET_PLATFORM ?= linux/amd64
PYTHON ?= python3

.PHONY: build test eval-run eval-score

build:
	docker build --platform "$(TARGET_PLATFORM)" -t "$(IMAGE_NAME)" .

test:
	$(PYTHON) -m unittest discover -s tests -q

eval-run:
	SCENARIO="$(SCENARIO)" IMAGE_NAME="$(IMAGE_NAME)" sh scripts/run_evaluation.sh

eval-score:
	SCENARIO="$(SCENARIO)" sh scripts/score_evaluation.sh
