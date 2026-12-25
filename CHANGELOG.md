# Changelog

## [0.5.17](https://github.com/jr200-labs/charter/compare/charter-v0.5.16...charter-v0.5.17) (2026-12-25)


### Features

* **runners:** audit and reconcile repository runner profiles ([#75](https://github.com/jr200-labs/charter/issues/75)) ([2302d79](https://github.com/jr200-labs/charter/commit/2302d798bb8aa44ab06b6770ab81da9eddb85449))

## [0.5.16](https://github.com/jr200-labs/charter/compare/charter-v0.5.15...charter-v0.5.16) (2026-12-25)


### Bug Fixes

* **deps:** integrate dependency updates ([#74](https://github.com/jr200-labs/charter/issues/74)) ([ca5411d](https://github.com/jr200-labs/charter/commit/ca5411d2f1bcfe6eb4be4fb502308774b766202b))
* **server:** let approved requests wait through slow scans and applies ([#72](https://github.com/jr200-labs/charter/issues/72)) ([f7f3030](https://github.com/jr200-labs/charter/commit/f7f303099f55138fa10fa5187bfcf3b445a8cd57))

## [0.5.15](https://github.com/jr200-labs/charter/compare/charter-v0.5.14...charter-v0.5.15) (2026-12-24)


### Bug Fixes

* **audit:** scope shared rule drift and show observed app permissions ([#68](https://github.com/jr200-labs/charter/issues/68)) ([0bfc606](https://github.com/jr200-labs/charter/commit/0bfc60634f782e3688f8e2daf563e3ee6896efb6))
* **server:** queue approved applies during scans and other applies ([#70](https://github.com/jr200-labs/charter/issues/70)) ([16fde5b](https://github.com/jr200-labs/charter/commit/16fde5bec8c03a1b05a97298cc8f0bc611cac0f6))

## [0.5.14](https://github.com/jr200-labs/charter/compare/charter-v0.5.13...charter-v0.5.14) (2026-12-24)


### Bug Fixes

* **runtime:** ignore inactive review settings in ruleset comparisons ([#62](https://github.com/jr200-labs/charter/issues/62)) ([ef80652](https://github.com/jr200-labs/charter/commit/ef8065290798ade842afd2d282ab786d9dc0c1d8))


### Build System

* package the runtime in a scratch image ([#64](https://github.com/jr200-labs/charter/issues/64)) ([067e6ab](https://github.com/jr200-labs/charter/commit/067e6ab276754da4bff89dc58438c321d4c86ef1))

## [0.5.13](https://github.com/jr200-labs/charter/compare/charter-v0.5.12...charter-v0.5.13) (2026-12-24)


### Bug Fixes

* **audit:** verify merge settings and expose rule changes ([#59](https://github.com/jr200-labs/charter/issues/59)) ([0eac971](https://github.com/jr200-labs/charter/commit/0eac971c83f19a61041f9d42967ba59c184eb62e))
* **runtime:** finish long scans and record automatic apply outcomes ([#61](https://github.com/jr200-labs/charter/issues/61)) ([9d18a19](https://github.com/jr200-labs/charter/commit/9d18a19c0f3ba08641950b9b3136296073d5ce19))

## [0.5.12](https://github.com/jr200-labs/charter/compare/charter-v0.5.11...charter-v0.5.12) (2026-12-24)


### Bug Fixes

* **helm:** default to the chart release image ([#57](https://github.com/jr200-labs/charter/issues/57)) ([a42dedd](https://github.com/jr200-labs/charter/commit/a42deddab911839ab45416041f05791ecfdad646))

## [0.5.11](https://github.com/jr200-labs/charter/compare/charter-v0.5.10...charter-v0.5.11) (2026-12-24)


### Bug Fixes

* verify effective rules while Charter serves health checks ([#54](https://github.com/jr200-labs/charter/issues/54)) ([95e29fb](https://github.com/jr200-labs/charter/commit/95e29fb49ab73d702eec697296c90d3d1a6db20b))

## [0.5.10](https://github.com/jr200-labs/charter/compare/charter-v0.5.9...charter-v0.5.10) (2026-12-24)


### Bug Fixes

* revalidate charter plans with the audit client ([e44fc70](https://github.com/jr200-labs/charter/commit/e44fc70d3c2fbbf05153125dce267a5877ab147a))
* revalidate charter plans with the audit client ([27076a9](https://github.com/jr200-labs/charter/commit/27076a9b5844e595df6d2c9d673cbadacdbb84cc))

## [0.5.9](https://github.com/jr200-labs/charter/compare/charter-v0.5.8...charter-v0.5.9) (2026-12-23)


### Features

* **observability:** correlate charter traces and expose operation metrics ([cd74659](https://github.com/jr200-labs/charter/commit/cd74659c53d892efde69d50af59ad5687529ee0f))


### Bug Fixes

* log specific charter apply failures ([ad7d24b](https://github.com/jr200-labs/charter/commit/ad7d24b2cc8324de970c8722de60466350ce1d3b))

## [0.5.8](https://github.com/jr200-labs/charter/compare/charter-v0.5.7...charter-v0.5.8) (2026-12-23)


### Features

* reconcile protected publisher promotion branches ([3db6e90](https://github.com/jr200-labs/charter/commit/3db6e905a36394152ed68c2c7409aa54caa0b509))
* reconcile protected publisher promotion branches ([f18405b](https://github.com/jr200-labs/charter/commit/f18405bfc590a2e51fa2f820de42e880a2024e9d))

## [0.5.7](https://github.com/jr200-labs/charter/compare/charter-v0.5.6...charter-v0.5.7) (2026-12-23)


### Bug Fixes

* show Charter build version throughout local bootstrap ([2b41bb0](https://github.com/jr200-labs/charter/commit/2b41bb0de01736467bf01f9c59d9b81a4fec129a))
* show Charter build version throughout local bootstrap ([888aa77](https://github.com/jr200-labs/charter/commit/888aa77bec6dff143249c6afc0c83f6d60867329))
* verify repository ruleset bypasses with a scoped credential ([00c02e9](https://github.com/jr200-labs/charter/commit/00c02e9000ae5a59a71e979db37cc9a74a746225))
* verify repository ruleset bypasses with a scoped credential ([798071e](https://github.com/jr200-labs/charter/commit/798071e214ab9e5e34d78e8654069a1e6444dcce))

## [0.5.6](https://github.com/jr200-labs/charter/compare/charter-v0.5.5...charter-v0.5.6) (2026-12-23)


### Bug Fixes

* report omitted repository settings as unverified ([858c3a6](https://github.com/jr200-labs/charter/commit/858c3a64780e41144ee76cd0251857dc58989f05))
* report omitted repository settings as unverified ([054d041](https://github.com/jr200-labs/charter/commit/054d0411c473e137e38f67335cb53a856d081da5))

## [0.5.5](https://github.com/jr200-labs/charter/compare/charter-v0.5.4...charter-v0.5.5) (2026-12-22)


### Features

* correlate Charter logs scan history and operation metrics ([d67caac](https://github.com/jr200-labs/charter/commit/d67caac43228c5c84df1cbfd5e4f0dd89d77136c))


### Bug Fixes

* **deps:** update dependency jr200-labs/github-action-templates to shared-v0.1.161 ([30cd03e](https://github.com/jr200-labs/charter/commit/30cd03e999369657421f3c667632325884c66b5d))
* **deps:** update ghcr.io/jr200-labs/charter docker tag to v0.5.4 ([cf16ed3](https://github.com/jr200-labs/charter/commit/cf16ed31f09005ac71af4feb7f20cb07bfed0f39))

## [0.5.4](https://github.com/jr200-labs/charter/compare/charter-v0.5.3...charter-v0.5.4) (2026-12-22)


### Bug Fixes

* enable Renovate with the shared repository preset ([6c4722e](https://github.com/jr200-labs/charter/commit/6c4722eaa8186df0cb1e617d37d0bed722dc05b5))

## [0.5.3](https://github.com/jr200-labs/charter/compare/charter-v0.5.2...charter-v0.5.3) (2026-12-22)


### Bug Fixes

* handle unsupported scan settings and organization ruleset reads ([e29b7f2](https://github.com/jr200-labs/charter/commit/e29b7f25b4240a9d920ce5da7fcae575e236e642))
* handle unsupported scan settings and organization ruleset reads ([d319dbc](https://github.com/jr200-labs/charter/commit/d319dbca708fa9c927669632f5d9351d278bdc6c))
* tell bootstrap users to merge the configuration PR ([224fb74](https://github.com/jr200-labs/charter/commit/224fb74eab78339f0b81788c12a3713447aff8df))
* tell bootstrap users to merge the configuration PR ([d71fa41](https://github.com/jr200-labs/charter/commit/d71fa4175814893bca09bd9b91b5a510bdbc6405))

## [0.5.2](https://github.com/jr200-labs/charter/compare/charter-v0.5.1...charter-v0.5.2) (2026-12-22)


### Bug Fixes

* recognize GitHub repository Actions Variables permissions ([f39e106](https://github.com/jr200-labs/charter/commit/f39e1063f9039f4577d406b9c4afca57b4294de2))
* recognize GitHub repository Actions Variables permissions ([0dff9a1](https://github.com/jr200-labs/charter/commit/0dff9a182b3b503ca92a9659a8686ea75e647e00))

## [0.5.1](https://github.com/jr200-labs/charter/compare/charter-v0.5.0...charter-v0.5.1) (2026-12-22)


### Features

* add an interactive reset for unfinished controller setup ([14cf9d2](https://github.com/jr200-labs/charter/commit/14cf9d24076cb60d9123338ca41ba0d93bc9bbc5))
* add an interactive reset for unfinished controller setup ([abdf88e](https://github.com/jr200-labs/charter/commit/abdf88e07174ca015fcd414b49c9682b16ad5921))

## [0.5.0](https://github.com/jr200-labs/charter/compare/charter-v0.4.0...charter-v0.5.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* keep bootstrap recovery archives local and remove S3 support

### Features

* keep bootstrap recovery archives local and remove S3 support ([7abacb2](https://github.com/jr200-labs/charter/commit/7abacb296cdb6c19934ab615aea81f3108c2daaa))
* keep bootstrap recovery archives local and remove S3 support ([d5cf5bf](https://github.com/jr200-labs/charter/commit/d5cf5bf944824cbbeed1f957d02f90104f4fe98a))

## [0.4.0](https://github.com/jr200-labs/charter/compare/charter-v0.3.0...charter-v0.4.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* separate post-quantum registry and recovery keys from Flux

### Features

* separate post-quantum registry and recovery keys from Flux ([40d371b](https://github.com/jr200-labs/charter/commit/40d371bc4de907c52eb03a609783f3b5cae01158))

## [0.3.0](https://github.com/jr200-labs/charter/compare/charter-v0.2.5...charter-v0.3.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* separate verified registrations and coordinate bootstrap recovery

### Features

* separate verified registrations and coordinate bootstrap recovery ([20aded2](https://github.com/jr200-labs/charter/commit/20aded21a8f8be5a3f365ac0207aec253e74aa35))

## [0.2.5](https://github.com/jr200-labs/charter/compare/charter-v0.2.4...charter-v0.2.5) (2026-12-21)


### Bug Fixes

* keep setup retries in one tab and audit bootstrap checks ([87bcd1c](https://github.com/jr200-labs/charter/commit/87bcd1c1b2fe710e9be70371669b260b45eb9d76))
* keep setup retries in one tab and audit bootstrap checks ([8c47ca0](https://github.com/jr200-labs/charter/commit/8c47ca05ce2edebb5f407a7452a8bc2d4bef0c2d))
* log bootstrap progress locally before blocking operations ([528378a](https://github.com/jr200-labs/charter/commit/528378a55178b65f7dc2bee14348270ec8a9f0de))

## [0.2.4](https://github.com/jr200-labs/charter/compare/charter-v0.2.3...charter-v0.2.4) (2026-12-21)


### Bug Fixes

* defer repository variables until after GitHub App creation ([5774d80](https://github.com/jr200-labs/charter/commit/5774d807a1e8cb4c485e2a4175defb9aafed6d05))
* defer repository variables until after GitHub App creation ([0b02249](https://github.com/jr200-labs/charter/commit/0b02249b28ce0b1fd4f76388adb5baefd3912765))

## [0.2.3](https://github.com/jr200-labs/charter/compare/charter-v0.2.2...charter-v0.2.3) (2026-12-21)


### Bug Fixes

* select the configured recovery key from an age identity file ([2f81e07](https://github.com/jr200-labs/charter/commit/2f81e0727a1a6bdfafab8db1b0f46cf5ca550cfc))

## [0.2.2](https://github.com/jr200-labs/charter/compare/charter-v0.2.1...charter-v0.2.2) (2026-12-21)


### Bug Fixes

* preserve the browser origin for local setup approvals ([1b99fca](https://github.com/jr200-labs/charter/commit/1b99fca9407c2eeb55f8af0d486c4505a73b890f))
* preserve the browser origin for local setup approvals ([1c64bf4](https://github.com/jr200-labs/charter/commit/1c64bf4d3b06299cf4c3de1edb1522fc095aa3e8))

## [0.2.1](https://github.com/jr200-labs/charter/compare/charter-v0.2.0...charter-v0.2.1) (2026-12-21)


### Features

* launch setup with a verified temporary release binary ([3b2e806](https://github.com/jr200-labs/charter/commit/3b2e806e67c0e86407aa8f2d7dc1de519ef1254d))

## [0.2.0](https://github.com/jr200-labs/charter/compare/charter-v0.1.1...charter-v0.2.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* bootstrap GitHub Apps and Flux from a local Charter binary

### Features

* bootstrap GitHub Apps and Flux from a local Charter binary ([601b01a](https://github.com/jr200-labs/charter/commit/601b01a6566e7b30f3fda5e47a493f42a3ac036f))

## [0.1.1](https://github.com/jr200-labs/charter/compare/charter-v0.1.0...charter-v0.1.1) (2026-12-21)


### Features

* register GitHub Apps and verify installation access ([9244f12](https://github.com/jr200-labs/charter/commit/9244f12e4ab0ebddfc360e60184a82c2a0f2c00c))
* register GitHub Apps and verify installation access ([032bae3](https://github.com/jr200-labs/charter/commit/032bae3eeaf2e0206e2ed6def9dd00462d6b6318))

## 0.1.0 (2026-12-21)


### Features

* manage GitHub repository policies with Charter ([d67cbfa](https://github.com/jr200-labs/charter/commit/d67cbfa0ae0b9f30123f6766746f428cc6bb61a0))
* manage GitHub repository policies with Charter ([018f792](https://github.com/jr200-labs/charter/commit/018f7921cea1b45a9245d44eae3a8076c596c4d8))


### Bug Fixes

* preserve Charter release settings during shared sync ([f6eeed4](https://github.com/jr200-labs/charter/commit/f6eeed404d0f9a1d293b2ab9f4b778d4f59d862f))
* preserve Charter release settings during shared sync ([768af7c](https://github.com/jr200-labs/charter/commit/768af7c50191c272d05fc47b204d633a175ad17c))
