# Charter

Charter keeps GitHub repositories in an organisation set up the same way. Write down your rules once and Charter checks both existing and newly created repositories.

For example, you can allow only squash merges, delete branches after a merge and protect the default branch from deletion. Charter shows what would change before you give it permission to make changes.

## Quick start

With Rust installed, check the [example settings](examples/charter.yaml) locally.

```sh
cargo run --locked -- --policy examples/charter.yaml validate
```

Replace `example` with your organisation name. Set `GH_TOKEN` to a GitHub token that can read the repositories and their rules, then run the following command.

```sh
cargo run --locked -- --policy examples/charter.yaml audit your-organisation
```

An audit leaves your settings untouched. [Read the guide](docs/index.qmd) to review changes or set up automatic checks.

## Set up GitHub Apps

On Apple silicon Macs or x86-64 Linux with glibc, replace `example/operations` with the repository containing your `bootstrap/charter.yaml`. Run this from any directory on your computer.

```sh
curl -fsSL https://raw.githubusercontent.com/jr200-labs/charter/master/setup.sh | bash -s -- example/operations
```

The [launcher](setup.sh) downloads the release selected by `cli_tag` in your settings repository, checks its SHA-256 checksum and removes the binary when it exits. Sign in with `gh` and configure `kubectl` first. Install the Flux CLI if your setup uses Flux. For a new installation Charter creates a separate recovery key on this computer. Keep an offline copy away from the encrypted backup. Review the settings in your browser before approving.

To discard an unfinished registration, read the [reset instructions](docs/index.qmd#start-over-after-an-interrupted-setup) first.

Append `plan` to the command to inspect the settings without making changes. See the [setup guide](docs/index.qmd#register-a-github-app) for prerequisites and recovery.

## Contributing

Run `cargo test --workspace --locked` before opening a pull request. Use made-up accounts in examples and tests.

## License

[MIT](LICENSE)

## Observability

Charter JSON logs carry a trace ID, operation, duration and classified failure.
Scan and apply history include the trace ID so you can find the corresponding
logs. Requests accept W3C trace context and return an `X-Charter-Trace-Id` header.
The queued scan keeps its parent trace across a restart.

Scrape `/metrics` for operation counts, latency histograms, failure reasons,
queue depth and the last apply outcome. Set `traceEndpoint` in the chart to
export spans to an OTLP/HTTP collector. Trace export uses a bounded queue.
Exporter failures and dropped spans appear in metrics and never block reconciliation.
