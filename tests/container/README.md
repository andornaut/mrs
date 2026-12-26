# Container tooling

`make check` runs the project's checks in stock containers. Each container gets
a read-only copy of the source, which leaves out ignored files, and installs
dependencies in its own scratch space. Nothing is written back to the checkout.
CI exports only the coverage report.

WORKAROUND: A scoped npm override keeps the Markdown lint dependency graph on a
[KaTeX](https://github.com/advisories/GHSA-238p-pmpm-9mq7) release patched for
that advisory. Remove the override when the upstream CLI dependency graph
resolves a patched version without it.
