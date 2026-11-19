BINARY := crocquic

.PHONY: build cross test integration
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) .
cross:
	bash scripts/build.sh
test:
	go test ./...
integration: build
	python3 scripts/test_crocquic.py --binary ./$(BINARY)
