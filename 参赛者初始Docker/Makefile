SHELL := /bin/sh
PROJECT_ROOT := $(abspath $(dir $(firstword $(MAKEFILE_LIST))))
REPO_ROOT := $(abspath $(PROJECT_ROOT)/..)

IMAGE_NAME ?= 0xmole:v1
TARGET_PLATFORM ?= linux/amd64
PYTHON_BASE ?=

.PHONY: help check build train-run train-score train-test clean

help:
	@echo "make build                      从仓库根构建镜像"
	@echo "make train-test SCENARIO=A1     运行并评分一个公开场景"
	@echo "make clean                      删除本地输出"

check:
	@docker info >/dev/null

build: check
	docker build --platform "$(TARGET_PLATFORM)" $(if $(PYTHON_BASE),--build-arg "PYTHON_BASE=$(PYTHON_BASE)") \
		-f "$(PROJECT_ROOT)/Dockerfile" -t "$(IMAGE_NAME)" "$(REPO_ROOT)"

train-run:
	@SCENARIO="$(SCENARIO)" IMAGE_NAME="$(IMAGE_NAME)" sh "$(PROJECT_ROOT)/scripts/run_training.sh"

train-score:
	@SCENARIO="$(SCENARIO)" sh "$(PROJECT_ROOT)/scripts/score_training.sh"

train-test: train-run
	@$(MAKE) -f "$(PROJECT_ROOT)/Makefile" train-score

clean:
	@rm -rf "$(PROJECT_ROOT)/.local-output"
