# hust-connect contributor guidelines

These rules apply to all agents working in this repository.

## Git operations

Only read-only Git operations are allowed by default. Use commands such as
`git status`, `git diff`, `git log`, and `git show` to inspect the repository.

Any Git operation that changes the working tree, index, history, references,
or configuration requires an explicit user request. This includes `git fetch`,
which can update local references. The same rules apply through scripts and tools.

Authorization is specific. Implementing a change does not authorize a commit,
and permission to commit does not authorize a push.

Use the commit message format `type: title` by default; do not include a body.

## Documentation

Leave documentation unchanged unless the user explicitly requests an edit or
the narrow exception below applies. Creating, deleting, or reorganizing documents
always requires an explicit request. This includes standalone plans and reports.

If your changes make existing documentation clearly inaccurate, you may correct
the affected text or example in place. Preserve the surrounding style and
structure. If a larger rewrite is needed, report the discrepancy and leave
the rewrite for the user to authorize.

## Product scope and user experience

Keep hust-connect focused on the HUST campus VPN. Design for students with
no networking background. The primary workflow is **download, click, connect**.

- Choose sensible defaults and keep advanced settings optional. Explain what
  the user needs to do in brief, plain language.
- Do not add unrelated services, general-purpose network management, traffic
  analysis, usage statistics, telemetry, or reporting dashboards.
- Keep diagnostics local and collect only what is needed to troubleshoot
  connection problems. Keep credentials, session tokens, authentication URLs,
  and other private data out of logs and reports. Use synthetic test data.

## Implementation and dependencies

- Preserve existing behavior and public interfaces unless the task requires a
  change. Avoid unrelated refactoring, formatting, and renaming.
- Every new file, module, abstraction, or dependency must solve a concrete
  problem in the current task. Prefer the simplest solution that works.
- Reuse existing implementations where practical. Avoid duplicate logic,
  speculative abstractions, and configuration options without a demonstrated need.
- Weigh each new dependency against its build, distribution, and maintenance costs.
- Base error handling on observed failures, documented behavior, or credible risks.
  Avoid speculative checks, retries, and fallbacks for remote possibilities.
  Preserve safeguards for credentials, user data, and system network settings.

## Platform compatibility

Prefer capability checks over platform or version checks. Address differences
at the level where they arise, such as the operating system (Linux, Windows,
macOS, Android), Linux distribution (Fedora, Ubuntu), or desktop environment
(KDE Plasma, GNOME). Avoid hard-coding combinations of these and their versions.

Use version-specific workarounds only when evidence identifies the affected
versions and a general fix is impractical. Isolate each workaround and explain
when it can be removed.

## Testing, verification, and cleanup

- Prefer test-driven development (TDD) for new features and bug fixes. Write or
  extend a focused test first and run it to confirm it fails for the expected
  reason (red). Make the smallest change that passes the same test (green),
  then refactor as needed and rerun the tests.
- Test observable behavior and meaningful failure cases. Avoid coupling tests
  to implementation details.
- Run relevant checks and report what you verified and what remains untested.
  Distinguish cross-compilation from execution on the target platform and
  offline simulations from tests against the live campus VPN.
- Prefer temporary directories for disposable test files, logs, intermediate
  builds, and one-off scripts. Remove these promptly after use.
- Keep useful regression tests and requested deliverables. Remove only known
  disposable outputs of your task. Preserve pre-existing changes and files of
  uncertain ownership, including untracked and ignored files.
