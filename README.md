# Exhume Agent

An embeddable, investigator-led forensic assistant and terminal application for
the Exhume framework. The library owns investigation sessions and tool execution;
the `exhume-agent` binary provides the terminal interface.

Read the [getting-started guide](https://www.forensicxlab.com/docs/exhume_agent/getting-started)
for installation, provider setup and investigation workflows.

The default `tui` feature enables the CLI. Library consumers can disable default
features. The optional `sqlcipher` feature enables the indexer's encrypted SQLite
backend; Windows builds can use `sqlcipher-vendored-openssl`. Toolkit release
binaries include that backend. Agent credential prompts and recovery retry tools
are a separate integration; use the indexer CLI for that workflow today.
