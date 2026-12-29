# Patchscape

Read `docs/design.md` first: it holds the purpose, the rules that must hold and the roadmap. Before writing an integration, fill in its study in `docs/integrations.md`.

If `CLAUDE.local.md` exists, it holds private context. Never copy it, or anything it describes, into a tracked file, a commit message, an issue or a pull request: **this repository is public**. Examples and test data stay neutral.

## Commands

`task` lists the local tasks: `task test` starts PostgreSQL in Docker and runs every test on a separate database, `task ci` runs what the CI runs.

```sh
go build ./cmd/patchscape
go vet ./... && gofmt -l .
PATCHSCAPE_TEST_DATABASE_URL=postgres://… go test -race ./...   # ERASES this database
helm lint deploy/helm/patchscape --set server.existingSecret=x --set collector.existingSecret=y
```

Without the variable, the database tests are skipped: a green run then proves little. A throwaway database: `docker run --rm -d -p 5433:5432 -e POSTGRES_PASSWORD=test postgres:18`, then `postgres://postgres:test@localhost:5433/postgres`.

## Conventions

- Code, comments and documentation in English.
- Keep dependencies few: a small team maintains this two days a month.
- Never edit a migration that has been released: add a new file in `internal/store/migrations`.
- A change to ingestion needs a test in `internal/api/api_test.go`, above all if it can close a finding.
- Business rules go in configuration, never in code.
