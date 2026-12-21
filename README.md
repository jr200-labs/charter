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

Run `charter bootstrap plan --repo example/operations` to see which cluster, organisations and permissions Charter will use. Run `init` in place of `plan` to start. You approve access on GitHub. Charter saves an encrypted recovery file and checks that each organisation can be reached. See the [setup guide](docs/index.qmd#register-a-github-app).

## Contributing

Run `cargo test --workspace --locked` before opening a pull request. Use made-up accounts in examples and tests.

## License

[MIT](LICENSE)
