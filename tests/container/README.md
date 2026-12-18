# Container tooling

Native project checks run in stock containers through `make check`. Dependencies
are installed in container scratch. The checkout is read-only and full checks
export no artifacts. CI copies only its coverage report after checks finish.

WORKAROUND: A scoped npm override keeps the Markdown lint dependency graph on a
[KaTeX](https://github.com/advisories/GHSA-238p-pmpm-9mq7) release patched for
that advisory. Remove the override when the upstream CLI dependency graph
resolves a patched version without it.
