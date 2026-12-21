# Changelog

## [1.2.1](https://github.com/postalsys/vmc/compare/v1.2.0...v1.2.1) (2026-12-21)


### Bug Fixes

* reject CA leaf certificates and enforce issuer path length limits ([c5d3642](https://github.com/postalsys/vmc/commit/c5d364274a5e586940fd9d275a47fa36fae83e83))

## [1.2.0](https://github.com/postalsys/vmc/compare/v1.1.5...v1.2.0) (2026-12-18)


### Features

* trust the GoDaddy Verified Mark root ([a486133](https://github.com/postalsys/vmc/commit/a486133dfcad02c0a537ee8d72ea6700543ea469))


### Bug Fixes

* build the root store in a stable file order ([1e23e7d](https://github.com/postalsys/vmc/commit/1e23e7d225dd5fedc58cb2455fe0dba7bcffc43c))
* harden bundle, subject and logo parsing; mint test chains ([8c4059c](https://github.com/postalsys/vmc/commit/8c4059c059d008fced1ead02fe0934397f2a4c4a))
* verify certificate signatures during chain validation ([1189960](https://github.com/postalsys/vmc/commit/11899607e69e1af8d32cc9d657531e73417f8430))

## [1.1.5](https://github.com/postalsys/vmc/compare/v1.1.4...v1.1.5) (2026-06-23)


### Bug Fixes

* **deps:** bump @peculiar/asn1-* to 2.8.0 ([#8](https://github.com/postalsys/vmc/issues/8)) ([0a976ee](https://github.com/postalsys/vmc/commit/0a976ee90b3005cd70bec3837bc2b3e2b3f7c157))

## [1.1.4](https://github.com/postalsys/vmc/compare/v1.1.3...v1.1.4) (2026-03-03)


### Bug Fixes

* trigger build ([f44effb](https://github.com/postalsys/vmc/commit/f44effbc707ccb55327ea68fae00451130386987))

## [1.1.3](https://github.com/postalsys/vmc/compare/v1.1.2...v1.1.3) (2026-02-03)


### Bug Fixes

* trigger build ([0ae588b](https://github.com/postalsys/vmc/commit/0ae588b1c63cd0bcadbdc355f742503497064792))

## [1.1.2](https://github.com/postalsys/vmc/compare/v1.1.1...v1.1.2) (2025-05-11)


### Bug Fixes

* **root-store:** Added SSL.com root certs for VMC ([28d4eba](https://github.com/postalsys/vmc/commit/28d4ebac2b5c5bc910b2aa47be75212e96af3f91))

## [1.1.1](https://github.com/postalsys/vmc/compare/v1.1.0...v1.1.1) (2025-04-21)


### Bug Fixes

* **root-store:** Added GlobalSign root certificate ([7117018](https://github.com/postalsys/vmc/commit/71170189da3dc820074428328b38da6b5fcd41c6))

## [1.1.0](https://github.com/postalsys/vmc/compare/v1.0.8...v1.1.0) (2024-11-05)


### Features

* **cert-type:** Detect if a certificate is VMC or CMC ([6123c0e](https://github.com/postalsys/vmc/commit/6123c0e47fe71195b5727cfe9fa0125560789b63))

## [1.0.8](https://github.com/postalsys/vmc/compare/v1.0.7...v1.0.8) (2024-02-05)


### Bug Fixes

* **deploy:** include package-lock file ([593c56a](https://github.com/postalsys/vmc/commit/593c56a8be7fba223c6a0dcdf48a2af446b13ba9))

## [1.0.7](https://github.com/postalsys/vmc/compare/v1.0.6...v1.0.7) (2024-02-05)


### Bug Fixes

* **autodeploy:** deploy with Github actions ([4a19baa](https://github.com/postalsys/vmc/commit/4a19baaa8e6c4391041468d5011f5e455323d1d8))
