.PHONY: test test-integration test-coverage vet generate check-generated

test:
	go test -race . ./authweb ./oauth ./oauthflow/... ./internal/... ./authsql ./session ./examples

test-integration:
	go test -race ./authgorm ./session/gormsession

test-coverage:
	go test -race -cover . ./authweb ./oauth ./oauthflow/... ./internal/... ./authsql ./session
	go test -race -cover ./authgorm ./session/gormsession

vet:
	go vet ./...
	go -C examples/goforj-web vet ./...
	go -C integration/rawlogin vet ./...
	go -C integration/sqlsessions vet ./...

generate:
	python3 scripts/readme.py

check-generated:
	python3 scripts/readme.py --check
