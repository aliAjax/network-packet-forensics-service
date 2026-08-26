APP=network-forensics
.PHONY: test vet build run smoke
test:
	go test ./...
vet:
	go vet ./...
build:
	go build ./...
run:
	HTTP_ADDR=:8090 go run ./cmd/forensicsd
smoke:
	bash scripts/smoke.sh
