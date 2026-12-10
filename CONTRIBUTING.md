# Contributing to qshift

Thanks for helping. The most useful contributions are reports of what the scanner gets wrong:

- **A false alarm**: qshift flags code or config that is fine. Use the "False alarm" issue form.
- **A missed detection**: qshift does not see cryptography that it should. Use the "Missed detection" issue form.

A small example (a few lines of code or config) is worth more than a long description. Please leave out keys, tokens and private code.

## Building and testing

qshift is a single Go program. With Go installed:

```
go build ./cmd/qshift
go vet ./...
go test ./...
```

`go test ./...` also scans this repository itself and fails if it grades below A+. A line that uses weak or classic cryptography on purpose (a test, an example) gets a `qshift:ignore <rule-id> <reason>` comment.

## Adding or changing a rule

- Rules are YAML files under `rules/<language>/`. Each rule has an id, the pattern it matches and the text shown with the finding.
- Add a short example file under `testdata/source/<language>/` and the findings you expect to the list in `internal/scan/source/source_test.go` (`TestCorpus`).
- Add a line that must NOT be flagged as well, so the rule cannot turn noisy later.
- A rule should match real code, not one project's file names.

## Pull requests

- Keep a pull request to one change, with tests.
- Run `go vet ./...` and `go test ./...` before you open it.
- By sending a pull request you agree that your contribution is licensed under the Apache License 2.0, like the rest of the project.

## Code of conduct

This project follows the [code of conduct](CODE_OF_CONDUCT.md).
