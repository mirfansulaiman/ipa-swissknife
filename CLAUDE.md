# IPA Swissknife — agent instructions

Project context, folder rules and commands: [CONTEXT.md](CONTEXT.md). How to contribute:
[CONTRIBUTING.md](CONTRIBUTING.md). Security controls and open risks: [SECURITY.md](SECURITY.md).
This project follows a written set of development standards (last audit 2026-12-04).

## Testing conventions (TDD)

- New behavior follows Red-Green-Refactor, one behavior per cycle, one feature in progress at a time.
- RED: write failing tests first and stop. Do not write implementation in the same step.
  Run the tests and confirm they fail for the expected reason.
- GREEN: write the minimum code that makes the current tests pass. Nothing extra.
- REFACTOR: clean up with tests green after every change. Do not skip this step.
- Never edit, weaken, skip or delete a test to make it pass. If a test looks wrong, stop and say so.
- Tests in `tests/characterization/` are read-only.
- Do not claim a feature works until lint, unit/integration and (where required) end-to-end tests
  have actually run and passed. Show the command and its result.
- Tests use Arrange-Act-Assert, are named after behavior (`should_reject_expired_token`), test
  observable behavior rather than internals, and cover negative, boundary and authorization cases.
- Prefer stubs/fakes over mocks; mock only when the interaction itself is the requirement.
