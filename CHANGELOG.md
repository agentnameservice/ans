# Changelog

## [0.2.2](https://github.com/agentnameservice/ans/compare/v0.2.1...v0.2.2) (2026-12-16)


### Features

* **ra:** add ens identity kind (ENSv2 owner proof) ([#175](https://github.com/agentnameservice/ans/issues/175)) ([e11c809](https://github.com/agentnameservice/ans/commit/e11c80949837be0ab923bbd54bcd5125bc45a2ab))


### Bug Fixes

* **cert:** bind identity certificates to agent DNS names ([#172](https://github.com/agentnameservice/ans/issues/172)) ([216496f](https://github.com/agentnameservice/ans/commit/216496f8df2acd532099a9e5ac5dcacc6636b5ae))
* **tl:** keep every published /root-keys line across key changes ([#180](https://github.com/agentnameservice/ans/issues/180)) ([aba39f2](https://github.com/agentnameservice/ans/commit/aba39f259447e2b2d079f36106bbf082de674f12))
* **tl:** reject checkpoint history sizes above int64 ([#184](https://github.com/agentnameservice/ans/issues/184)) ([a5c0199](https://github.com/agentnameservice/ans/commit/a5c0199fb044b30cb33a73d215138a6c99e0619f))


### Performance Improvements

* **tl:** sign receipts once per event and reuse status tokens until exp ([#179](https://github.com/agentnameservice/ans/issues/179)) ([b1dd62e](https://github.com/agentnameservice/ans/commit/b1dd62e8b471ac296a34ad72b32e0ae6f7022242))

## [0.2.1](https://github.com/agentnameservice/ans/compare/v0.2.0...v0.2.1) (2026-12-03)


### Features

* **keymanager:** add AWS KMS adapter for TL and RA signing keys ([#169](https://github.com/agentnameservice/ans/issues/169)) ([9150f25](https://github.com/agentnameservice/ans/commit/9150f25827a66f528d859df306cf25f76ab0218c))


### Documentation

* add layered architecture diagrams ([#163](https://github.com/agentnameservice/ans/issues/163)) ([30898fe](https://github.com/agentnameservice/ans/commit/30898fe9986192f6809575ef1be4d51adc0676ce))
* **api:** clarify V2 verification ownership errors ([#158](https://github.com/agentnameservice/ans/issues/158)) ([78cc661](https://github.com/agentnameservice/ans/commit/78cc66163ea1ff06d00e2fd0ad4af3ca88a3d82a))


### Miscellaneous

* adopt shared ANS governance guidance ([#147](https://github.com/agentnameservice/ans/issues/147)) ([36269ae](https://github.com/agentnameservice/ans/commit/36269ae793fb95bcee2d5dae313a9bf6b340614b))

## [0.2.0](https://github.com/agentnameservice/ans/compare/v0.1.6...v0.2.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **module:** importers must switch from github.com/godaddy/ans to github.com/agentnameservice/ans; the old import path no longer resolves against this repository.

### Features

* **ans-verify:** accept an FQDN and resolve its ANS badge ([#131](https://github.com/agentnameservice/ans/issues/131)) ([a0a6d3c](https://github.com/agentnameservice/ans/commit/a0a6d3c0e55063e5553ce4fd98cc457650b4ccd3))
* **ans-verify:** verify attested metadata hashes against the served descriptor ([#112](https://github.com/agentnameservice/ans/issues/112)) ([3504947](https://github.com/agentnameservice/ans/commit/350494779f5bef53c196f335adf92c77c927eb8d)), closes [#99](https://github.com/agentnameservice/ans/issues/99)
* **finder:** make the publisher host free-text searchable ([#94](https://github.com/agentnameservice/ans/issues/94)) ([d8ed4bb](https://github.com/agentnameservice/ans/commit/d8ed4bb6b105863710a07dfce9ceb1c3145de486))
* **ra:** AI Catalog generation, FQDN exclusivity, and seal-before-success activation ([#47](https://github.com/agentnameservice/ans/issues/47)) ([daf5ba1](https://github.com/agentnameservice/ans/commit/daf5ba12d0f5e49a130d193e842d1ee4aa906892))
* **ra:** default discovery profiles to ANS_DNSAID; real-DNS demo tooling ([#89](https://github.com/agentnameservice/ans/issues/89)) ([79fb0b9](https://github.com/agentnameservice/ans/commit/79fb0b960c218622853c7c5e288a47d5dcf1ea11))
* **ra:** Implement ARD-compliant discovery service and event feed ([#46](https://github.com/agentnameservice/ans/issues/46)) ([9dbc5c1](https://github.com/agentnameservice/ans/commit/9dbc5c17185baed158f286ff0584c59807104da4))


### Bug Fixes

* **dns:** compare SVCB TargetName as effective target, not presentation string ([#108](https://github.com/agentnameservice/ans/issues/108)) ([f6a3fee](https://github.com/agentnameservice/ans/commit/f6a3fee459fc4fa35cf5ad7cef8dedc4b2de54d3))
* **dns:** match the HTTPS record by SvcParam subset, with alpn as a list ([#116](https://github.com/agentnameservice/ans/issues/116)) ([92b5760](https://github.com/agentnameservice/ans/commit/92b5760d59dabbdffbb1692be6436df90e52bc21))
* **dns:** split alpn on the escape form that actually reaches the verifier ([#118](https://github.com/agentnameservice/ans/issues/118)) ([83875d0](https://github.com/agentnameservice/ans/commit/83875d0572287821489c8dc5fc9cf37142ee35f0))
* **docs:** use service origins and verify Swagger asset integrity ([#135](https://github.com/agentnameservice/ans/issues/135)) ([568f445](https://github.com/agentnameservice/ans/commit/568f445aa30ada6c081177ff75524681b86eb53c))
* **module:** move module path to github.com/agentnameservice/ans ([#93](https://github.com/agentnameservice/ans/issues/93)) ([93e5bf9](https://github.com/agentnameservice/ans/commit/93e5bf91ec3bbe643ed380ad3bb3376466bdbbe6))
* **ra:** attest only the DNS records verification actually found ([#106](https://github.com/agentnameservice/ans/issues/106)) ([2c4a1de](https://github.com/agentnameservice/ans/commit/2c4a1dea8688f5b6d569d38d2a7be38455ca348f))
* **ra:** bind ACME issuance to owners and verify certificate chains ([#126](https://github.com/agentnameservice/ans/issues/126)) ([7a0bfa1](https://github.com/agentnameservice/ans/commit/7a0bfa16d9a66826fa9e5e662ed4e6e1c8164712))
* **ra:** emit v-prefixed ANSName version segment in TXT version= values ([#71](https://github.com/agentnameservice/ans/issues/71)) ([facb1ba](https://github.com/agentnameservice/ans/commit/facb1ba0894339e3889790ef51fff254048a3878)), closes [#69](https://github.com/agentnameservice/ans/issues/69)
* **ra:** publish certificate snapshots and protect revocation delivery ([#128](https://github.com/agentnameservice/ans/issues/128)) ([cb71d0e](https://github.com/agentnameservice/ans/commit/cb71d0eebbff9f1153180eb25a2982f0a74b58a7))
* **ra:** seal the gate-verified ACME method into domainValidation ([#75](https://github.com/agentnameservice/ans/issues/75)) ([99152ec](https://github.com/agentnameservice/ans/commit/99152ecaef64d18c09a3cbe42391f342e35d8812)), closes [#61](https://github.com/agentnameservice/ans/issues/61)
* **release:** let GoReleaser infer the GitHub owner/name ([#67](https://github.com/agentnameservice/ans/issues/67)) ([e51993f](https://github.com/agentnameservice/ans/commit/e51993f781067202db7334fa4fb55e8b35e4e235))
* **tl:** generate logId as UUIDv7 as documented ([#72](https://github.com/agentnameservice/ans/issues/72)) ([996586d](https://github.com/agentnameservice/ans/commit/996586df8af6dbafe9b90b8f873e488002cbe9c1))
* **tl:** read V1 cert-attestation arrays in status-token builder ([#54](https://github.com/agentnameservice/ans/issues/54)) ([974ca94](https://github.com/agentnameservice/ans/commit/974ca9470dcf6e239250ea6c43cd44970c03c53d))
* **tl:** serialize ingestion, recover leaves, and derive certificate status ([#127](https://github.com/agentnameservice/ans/issues/127)) ([fda6db4](https://github.com/agentnameservice/ans/commit/fda6db49a18eec0e189b7e4cbae2c3ee01d62361))


### Documentation

* adopt DCO and AI-disclosure contribution policy ([#84](https://github.com/agentnameservice/ans/issues/84)) ([f1daf35](https://github.com/agentnameservice/ans/commit/f1daf35473141cd328891167609d396ef869368a))
* **deploy:** add native Ubuntu RA and TL setup ([#136](https://github.com/agentnameservice/ans/issues/136)) ([00b6d15](https://github.com/agentnameservice/ans/commit/00b6d15a3f35e62e7fbf1cd89bac088ea83926b6))
* fix stale comments ([#87](https://github.com/agentnameservice/ans/issues/87)) ([9383881](https://github.com/agentnameservice/ans/commit/938388112a4e35007d9b5612f364258587dc8bd3))
* **spec:** state what receipts and checkpoints prove and how their tree sizes relate ([#139](https://github.com/agentnameservice/ans/issues/139)) ([425b44d](https://github.com/agentnameservice/ans/commit/425b44d5830d58427a548a05c213de8d1c43d7c3))


### Miscellaneous

* require Apache-2.0 for new contributions ([#152](https://github.com/agentnameservice/ans/issues/152)) ([ce10fa9](https://github.com/agentnameservice/ans/commit/ce10fa929f01f3f46bfb4e2731a6eada14ae470d))


### Code Refactoring

* **ra:** name the complete registration phase vocabulary ([#137](https://github.com/agentnameservice/ans/issues/137)) ([96a4223](https://github.com/agentnameservice/ans/commit/96a42233aab8cf1c45f71ec9c5eaf969990f6f29))

## [0.1.6](https://github.com/agentnameservice/ans/compare/v0.1.5...v0.1.6) (2026-06-26)


### Features

* **ra:** Adapter Style DNS Discovery Profiles ([6f26917](https://github.com/agentnameservice/ans/commit/6f2691755e045ee907e0530e42c42245912cb29d))
* **ra:** pluggable server-cert issuance via certificate-order lifecycle ([#45](https://github.com/agentnameservice/ans/issues/45)) ([1025db5](https://github.com/agentnameservice/ans/commit/1025db5cf569757577098e168896608851b0e509))
* verified identities — the who behind agents (did:web + did:key) ([#41](https://github.com/agentnameservice/ans/issues/41)) ([41d763e](https://github.com/agentnameservice/ans/commit/41d763e5983e6b88a0c9f78bb9e4339f897eab85))
* **verify:** add provider enumeration mode to ans-verify ([#32](https://github.com/agentnameservice/ans/issues/32)) ([0d80e66](https://github.com/agentnameservice/ans/commit/0d80e66419770ea9195fda48191b9465efab1600))


### Bug Fixes

* **tl:** emit DER C2SP checkpoint signatures ([#38](https://github.com/agentnameservice/ans/issues/38)) ([d94d531](https://github.com/agentnameservice/ans/commit/d94d531fed392594c0e9246d8a1e5fc8567496df))

## [0.1.5](https://github.com/godaddy/ans/compare/v0.1.4...v0.1.5) (2026-06-03)


### Features

* **ra:** make identityCsrPEM optional on agent registration ([#33](https://github.com/godaddy/ans/issues/33)) ([f4e0619](https://github.com/godaddy/ans/commit/f4e0619782ac145ea4feae123b7fd5490f3fc09a))

## [0.1.4](https://github.com/godaddy/ans/compare/v0.1.3...v0.1.4) (2026-05-28)


### Bug Fixes

* **domain:** point _ans-badge DNS record URL at transparency log ([#23](https://github.com/godaddy/ans/issues/23)) ([31adf40](https://github.com/godaddy/ans/commit/31adf40f28200beb65661c06c7507be36703b5ed))

## [0.1.3](https://github.com/godaddy/ans/compare/v0.1.2...v0.1.3) (2026-05-08)


### Bug Fixes

* **release:** trigger v0.1.3 release for windows-drop fix ([#8](https://github.com/godaddy/ans/issues/8)) ([bbb6193](https://github.com/godaddy/ans/commit/bbb619388e8d1671f3cfdd9a0eae96b2ef85636e))

## [0.1.2](https://github.com/godaddy/ans/compare/v0.1.1...v0.1.2) (2026-05-08)


### Code Refactoring

* **store:** replace mattn/go-sqlite3 with modernc.org/sqlite ([#5](https://github.com/godaddy/ans/issues/5)) ([61fd2b6](https://github.com/godaddy/ans/commit/61fd2b6292b00b86dac857725a6c86629d00091d))

## [0.1.1](https://github.com/godaddy/ans/compare/v0.1.0...v0.1.1) (2026-05-07)


### Features

* add release workflow with goreleaser and release-please ([a681d85](https://github.com/godaddy/ans/commit/a681d85f33420cbdc4331648541e78f796638d11))
