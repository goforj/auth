.PHONY: test test-integration test-coverage vet generate check-generated

test:
	go test -race . ./authweb ./oauth ./session ./examples

test-integration:
	go test -race ./authgorm ./session/gormsession

test-coverage:
	go test -race -cover . ./authweb ./oauth ./session
	go test -race -cover ./authgorm ./session/gormsession

vet:
	go vet ./...
	go -C examples/goforj-web vet ./...

generate:
	python3 scripts/readme.py

check-generated:
	python3 scripts/readme.py --check
