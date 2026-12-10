.PHONY: test test-integration test-coverage vet generate check-generated

test:
	go test -race ./session ./examples

test-integration:
	go test -race ./session/gormsession

test-coverage:
	go test -race -cover ./session
	go test -race -cover ./session/gormsession

vet:
	go vet ./...

generate:
	python3 scripts/readme.py

check-generated:
	python3 scripts/readme.py --check
