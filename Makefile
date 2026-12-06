IMAGE := gatekeeper:latest

.PHONY: build run test

build:
	docker build -t $(IMAGE) .

run: build
	mkdir -p out
	docker run --rm -v "$(PWD)/out:/app/out" $(IMAGE)

test: build
	docker run --rm $(IMAGE) pytest -v
