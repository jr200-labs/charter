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

Charter can fill in the GitHub form for you, check which repositories each App can use and save its keys in an encrypted file. You approve the App and its access on GitHub. See the [example](examples/apps.yaml) and [setup guide](docs/index.qmd#register-a-github-app).

## Contributing

Run `cargo test --workspace --locked` before opening a pull request. Use made-up accounts in examples and tests.

## License

[MIT](LICENSE)
