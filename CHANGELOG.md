# Changelog

## [0.1.8](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.7...kubernetes-axi-v0.1.8) (2026-12-16)


### Bug Fixes

* keep the credential-helper socket under the AF_UNIX path limit ([#76](https://github.com/knowttl/kubernetes-axi/issues/76)) ([eb580a0](https://github.com/knowttl/kubernetes-axi/commit/eb580a00a2873fd54b0c6d2ffda22f1afc6d30df))
* tighten retired-gate matcher and markdown file filters ([#74](https://github.com/knowttl/kubernetes-axi/issues/74)) ([028316d](https://github.com/knowttl/kubernetes-axi/commit/028316d7f35a825bdab41974eadc9f002439a857))


### Performance Improvements

* cache pinned kubectl and run local checks concurrently ([#69](https://github.com/knowttl/kubernetes-axi/issues/69)) ([d833c73](https://github.com/knowttl/kubernetes-axi/commit/d833c734a56eab5334c0a7f83f29c44e6c860cca))

## [0.1.7](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.6...kubernetes-axi-v0.1.7) (2026-12-01)


### Features

* enable native passthrough writes by default ([#67](https://github.com/knowttl/kubernetes-axi/issues/67)) ([a81132b](https://github.com/knowttl/kubernetes-axi/commit/a81132bff28a0ce8cf9637016770bfd51da8e0c7))

## [0.1.6](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.5...kubernetes-axi-v0.1.6) (2026-11-13)


### Bug Fixes

* bind resolved credentials independently of secret references ([#64](https://github.com/knowttl/kubernetes-axi/issues/64)) ([bfcb9db](https://github.com/knowttl/kubernetes-axi/commit/bfcb9db76d73485ca60af5d5bc6feebb3a3ac3b5))

## [0.1.5](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.4...kubernetes-axi-v0.1.5) (2026-11-13)


### Features

* support endpoint-scoped host relay TLS capabilities ([#62](https://github.com/knowttl/kubernetes-axi/issues/62)) ([b9ed339](https://github.com/knowttl/kubernetes-axi/commit/b9ed339f60317a6355aafae5096de6bd17b2613b))

## [0.1.4](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.3...kubernetes-axi-v0.1.4) (2026-11-13)


### Features

* add explicit host relay transport for cluster requests ([#59](https://github.com/knowttl/kubernetes-axi/issues/59)) ([0db2adb](https://github.com/knowttl/kubernetes-axi/commit/0db2adbe840bcd7a3f5c2e30d8fbc529ca4fa6e7))

## [0.1.3](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.2...kubernetes-axi-v0.1.3) (2026-11-02)


### Features

* add global JSON output for CLI responses ([#54](https://github.com/knowttl/kubernetes-axi/issues/54)) ([3025df1](https://github.com/knowttl/kubernetes-axi/commit/3025df16a22050ce786adb85796e0d81d47d7eea))


### Bug Fixes

* clarify native configuration edit policy ([#55](https://github.com/knowttl/kubernetes-axi/issues/55)) ([40bf570](https://github.com/knowttl/kubernetes-axi/commit/40bf570abbf3e35eaea58b290bdd4f24dcd1a6d0))
* correct command help routing and named-read selector validation ([#51](https://github.com/knowttl/kubernetes-axi/issues/51)) ([d246856](https://github.com/knowttl/kubernetes-axi/commit/d2468561ef4187a215e228c18acc58ed6a21b269))
* reject conflicting execution request timeouts before preparation ([#47](https://github.com/knowttl/kubernetes-axi/issues/47)) ([fe3693d](https://github.com/knowttl/kubernetes-axi/commit/fe3693dc5d2f3cfe53fa6e0ae6a940cf350ef02a))
* release safe hosted stream output without delay ([#49](https://github.com/knowttl/kubernetes-axi/issues/49)) ([032392b](https://github.com/knowttl/kubernetes-axi/commit/032392bdd10c6f1b15b1f859afda85a0aec20eb2))
* report hosted Kubernetes verification outcomes accurately ([#52](https://github.com/knowttl/kubernetes-axi/issues/52)) ([5a5fc2f](https://github.com/knowttl/kubernetes-axi/commit/5a5fc2f78a88a0338fbfefcad6aaa22efd72bf03))

## [0.1.2](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.1...kubernetes-axi-v0.1.2) (2026-11-02)


### Bug Fixes

* classify Kubernetes routes by subresource position ([#44](https://github.com/knowttl/kubernetes-axi/issues/44)) ([531dac2](https://github.com/knowttl/kubernetes-axi/commit/531dac24f688b1a0917976fba4a035d183893c9c))
* license the package under MIT ([#45](https://github.com/knowttl/kubernetes-axi/issues/45)) ([4f29596](https://github.com/knowttl/kubernetes-axi/commit/4f295961b2ba024b933e327c7a65e7aae3c1074a))
* preserve native server prefixes and context selection ([#42](https://github.com/knowttl/kubernetes-axi/issues/42)) ([dd9965e](https://github.com/knowttl/kubernetes-axi/commit/dd9965e79929b31e858d8ee14056dcbbb3466958))

## [0.1.1](https://github.com/knowttl/kubernetes-axi/compare/kubernetes-axi-v0.1.0...kubernetes-axi-v0.1.1) (2026-11-02)


### Bug Fixes

* repair Linux read diagnostics and pagination ([#38](https://github.com/knowttl/kubernetes-axi/issues/38)) ([f867919](https://github.com/knowttl/kubernetes-axi/commit/f867919f71af3c0f77eee644a8f871b5b404700a))
