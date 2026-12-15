# Changelog

## 2.6.0

### Overview
Use AWS-LC [v5.12.0](https://github.com/aws/aws-lc/releases/tag/v5.12.0) for ACCP
and AWS-LC-FIPS [v4.2.0](https://github.com/aws/aws-lc/releases/tag/v4.2.0) for ACCP-FIPS.

This release does not publish an `osx-x86_64` Jar. 2.5.0 is the last release that does.
See [Platform Support](https://github.com/corretto/amazon-corretto-crypto-provider#platform-support)
in the README for the classifiers each build publishes.

### Minor
* Moved ACCP-FIPS to AWS-LC-FIPS 4.x, covered by FIPS certificates [5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595) (dynamic) and [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) (static). ML-DSA is an approved service in that module, so ACCP-FIPS now registers ML-DSA KeyFactory, KeyPairGenerator and Signature, and `MlDsaUtils` works in FIPS builds.
* [PR 396:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/396) Support HMAC with precomputed keys
* [PR 433:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/433) Add build option for exposing self-test failure messages
* [PR 438:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/438) Generate Ed25519 keys without SunEC, extending Ed25519 support below JDK 15
* [PR 448:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/448) Remove the under-specified `AES` Cipher alias
* [PR 449:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/449) Remove the "legacy build" option
* [PR 458:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/458) Support for AES/CFB/NoPadding
* [PR 483:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/483) Support for X25519 key generation
* [PR 489:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/489) Support for ML-KEM
* [PR 498:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/498) Support for AES/KW/NoPadding
* [PR 500:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/500) Support for X25519 key agreement
* [PR 503:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/503) Support for HmacSHA224
* [PR 506:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/506) Add `EcUtils` with RFC 5915 EC private key encoding
* [PR 507:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/507) Allow a custom P source label for RSA OAEP
* [PR 515:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/515) Support for NONEwithRSASSA-PSS
* [PR 519:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/519) Support for NONEwithRSA
* [PR 531:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/531) Add `MlKemUtils` with ML-KEM seed private key expansion
* [PR 537:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/537) Support for NONEwithEd25519ph
* [PR 540:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/540) Add `DigestUtils.digestInfoWrap`
* [PR 543:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/543) Support for PBKDF2
* [PR 548:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/548) Make ML-KEM shared secrets destroyable
* [PR 553:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/553) Make ACCP X25519 usable by JSSE for TLS 1.3
* [PR 555:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/555) Support SHA3 digests in RSASSA-PSS
* [PR 561:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/561) Make ACCP ML-KEM usable by JSSE
* [PR 562:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/562) Support SHA3 digests in PKCS#1 v1.5 RSA signatures
* [PR 564:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/564) Always ship a multi-release Jar, so ML-KEM registers on KEM-capable JDKs. Building ACCP now requires JDK 17 or newer
* [PR 571:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/571) Support for AES/CTR/NoPadding
* [PR 574:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/574) Support the `Generic` output algorithm in KeyAgreement
* [PR 575:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/575) Select an ML-KEM parameter set on the generic ML-KEM KeyPairGenerator
* [PR 614:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/614) Add RFC 9180 HPKE base mode with the ML-KEM-768 and ML-KEM-1024 suites of draft-ietf-hpke-pq: an `HPKE` Cipher and KeyPairGenerator, `HpkeSpec`, `HpkePublicKey` and `HpkePrivateKey`. ACCP-FIPS does not register HPKE, which AWS-LC-FIPS implements outside its module boundary.

### Patch
* Removed ACCP's hand-rolled ML-KEM SubjectPublicKeyInfo encoder and decoder, which stood in for the `i2d_PUBKEY` and `d2i_PUBKEY` that AWS-LC-FIPS 3.x lacked for ML-KEM. ACCP-FIPS still supplies the RFC 9935 `seed` private-key decoder, which the FIPS module does not implement.
* Documented ACCP's current glibc floor (2.26, Amazon Linux 2) in a new Platform Support section. A future release will raise this floor when the release pipeline moves off Amazon Linux 2, and will be called out here when it happens.
* [PR 456:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/456) Throw InvalidKeyException from Signature init when the key's algorithm is null
* [PR 461:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/461) Increase the AWS-LC FIPS error message limit
* [PR 479:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/479) Remove use of the deprecated SecurityManager and AccessController
* [PR 480:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/480) Fix `AccessibleByteArrayOutputStream` buffer resize logic
* [PR 505:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/505) Check POSIX permissions on the native library before loading it
* [PR 521:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/521) Parse RSA keys carrying the id-RSASSA-PSS OID
* [PR 522:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/522) Add `toString()` to `EvpEcPublicKey`
* [PR 523:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/523) Add `toString()` to `EvpRsaPublicKey`
* [PR 524:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/524) Match elliptic curve aliases by OID instead of name
* [PR 526:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/526) Match public `EvpKey` hash codes to the JDK's on JDK 22 and newer
* [PR 527:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/527) Validate key agreement parameters before retaining the private key
* [PR 528:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/528) Miscellaneous defense-in-depth fixups
* [PR 529:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/529) Relax the experimental FIPS check for ML-KEM
* [PR 530:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/530) Zeroize sensitive buffers on more failure paths
* [PR 535:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/535) Throw IllegalBlockSizeException for undersized RSA ciphertext
* [PR 536:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/536) Remove the NONEwithRSA input length restriction
* [PR 541:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/541) Ignore rather than reject `KeyPairGenerator.initialize` for X25519, and restrict X25519 registration to JDK 12 and newer
* [PR 542:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/542) Re-initialize the AES-GCM native context when the IV length changes
* [PR 545:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/545) Deep-copy the encoded key in `HmacState.clone()`
* [PR 546:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/546) Reset the RSA Cipher buffer on init and on `doFinal` failure
* [PR 547:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/547) Zeroize native copies of sensitive `JByteArrayCritical` buffers
* [PR 572:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/572) Fix no-argument `doFinal` throwing on AES/CFB/NoPadding
* [PR 577:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/577) Decide ML-KEM seed handling from the linked AWS-LC rather than the build flavor
* [PR 591:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/591) Avoid heap copies for direct ByteBuffers in AES-GCM
* [PR 593:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/593) Reject non-positive values in `RSAPublicKeySpec`
* [PR 599:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/599) Throw InvalidParameterException for invalid ML-DSA and ML-KEM key sizes
* [PR 600:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/600) Accept `NamedParameterSpec` in the ML-DSA KeyPairGenerators
* [PR 601:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/601) Throw InvalidKeySpecException from `KeyFactory.generatePublic(null)`
* [PR 602:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/602) Stop marking converted keys as ephemeral
* [PR 603:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/603) Report the ML-DSA and ML-KEM parameter set from `Key.getParams()`
* [PR 609:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/609) Use PKCS#1 padding with keys carrying the id-RSASSA-PSS OID
* [PR 617:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/617) Follow the linked AWS-LC on the ML-KEM `both` private key CHOICE
* [PR 621:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/621) Accept the X25519 name for XDH keys in key translation
* [PR 624:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/624) Free a generated key pair's native key on destroy

## 2.5.0

### Minor
* [PR 397:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/397) Support for Concatenation KDFs
* [PR 399:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/399) Support for Counter KDFs
* [PR 394:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/394) Support for Ed25519 DSA
* [PR 421:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/421) Bump AWS-LC version to 1.42.0 and AWS-LC-FIPS version to 3.0.0
* [PR 422:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/422) Support "pure" ML-DSA, Bump AWS-LC version to 1.43.0
* [PR 423:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/423) Support "External Mu" ML-DSA
* [PR 424:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/424) Use ACCP for ML-DSA in EvpKeyFactoryTest (for now)
* [PR 426:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/426) Add null check to AesCbcSpi
* [PR 427:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/427) Add provider info string
* [PR 432:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/432) Support Ed25519ph, bump AWS-LC to v1.46.0yy
* [PR 434:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/434) Encode ML-DSA priv key as seed, expose MlDsaUtils

## 2.4.1

### Patch
* [PR 388: Revert PR 376](https://github.com/corretto/amazon-corretto-crypto-provider/pull/388)

## 2.4.0

### Minor
* [PR 380:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/380) Support for AES-CBC with NoPadding, PKCS5Padding, PKCS7Padding
* [PR 381:](https://github.com/corretto/amazon-corretto-crypto-provider/pull/381) Support for AES-CBC with ISO10126Padding

### Patch
* [PR 353: Static linking to libcrypto](https://github.com/corretto/amazon-corretto-crypto-provider/pull/353)
* [PR 356: Match SunRsaSign's behavior when setting null params](https://github.com/corretto/amazon-corretto-crypto-provider/pull/356)
* [PR 362: Fix IllegalArgumentException upon GCM decryption failure](https://github.com/corretto/amazon-corretto-crypto-provider/pull/362)
* [PR 363: Fix NullPointerException on invalid keys](https://github.com/corretto/amazon-corretto-crypto-provider/pull/363)
* [PR 361: Allow configuration of tmpdir to avoid issues with noexec on java.io.tmpdir](https://github.com/corretto/amazon-corretto-crypto-provider/pull/361)

## 2.3.3

### Overview
Starting from this version, build artifacts for MacOS AARCH64 (Arm64) are released.
The corresponding Jar is identified by `osx-aarch_64` classifier.
Please note that ACCP-FIPS does not have `osx-aarch_64` artifacts and `osx-aarch_64`
is only available for non-FIPS builds.

### Patch
* Use AWS-LC [v1.17.0](https://github.com/aws/aws-lc/releases/tag/v1.17.0) for ACCP
* Use AWS-LC [AWS-LC-FIPS-2.0.2](https://github.com/aws/aws-lc/releases/tag/AWS-LC-FIPS-2.0.2) for ACCP-FIPS
* [PR 335: Do not destroy linked public keys](https://github.com/corretto/amazon-corretto-crypto-provider/pull/335)
* [PR 329: Allow users to control the release of EVP context for AES-GCM](https://github.com/corretto/amazon-corretto-crypto-provider/pull/329)

## 2.3.2

### Overview
Starting from this version, build artifacts for MacOS X86-64 are released.
The corresponding Jar is identified by `osx-x86_64` classifier.
Please note that ACCP-FIPS does not have `osx-x86_64` artifacts and `osx-x86_64`
is only available for non-FIPS builds.

### Patch
* Use AWS-LC [v1.16.0](https://github.com/aws/aws-lc/releases/tag/v1.16.0) for ACCP
* Use [fips-2022-11-02](https://github.com/aws/aws-lc/tree/fips-2022-11-02) branch of AWS-LC at commit ID `329d23ce93d42b9017502ac24ca073ebdaa7660f` for ACCP-FIPS
* [PR 338: Avoid buffering cipher text for one-shot AES-GCM decrypt](https://github.com/corretto/amazon-corretto-crypto-provider/pull/338)
* [PR 336: Fix ByteBuffer position handling](https://github.com/corretto/amazon-corretto-crypto-provider/pull/336)
* [PR 333: Replace MessageDigest.isEqual with our own implementation](https://github.com/corretto/amazon-corretto-crypto-provider/pull/333)
* [PR 334: Let ECDSA Signature objects accept parameters](https://github.com/corretto/amazon-corretto-crypto-provider/pull/334)
* [PR 327: Github issue 326, NPE](https://github.com/corretto/amazon-corretto-crypto-provider/pull/327)

## 2.3.1

### Patches
* Use AWS-LC [v1.15.0](https://github.com/aws/aws-lc/releases/tag/v1.15.0) for ACCP
  * RSA performance on Graviton 2 has improved in version v1.15.0 of AWS-LC.
  * For more details, please refer to [the release notes for v1.15.0](https://github.com/aws/aws-lc/releases/tag/v1.15.0)
* Use [fips-2022-11-02](https://github.com/aws/aws-lc/tree/fips-2022-11-02) branch of AWS-LC at commit ID `d780e5e025c47cd782fd3d5d70a033e59fe80166` for ACCP-FIPS
* Round RSA key sizes up when generating keys for ACCP [PR 321](https://github.com/corretto/amazon-corretto-crypto-provider/pull/321)
* Throwing exceptions for too-short signatures [PR 320](https://github.com/corretto/amazon-corretto-crypto-provider/pull/320)

## 2.3.0

### Overview

Starting from this version, build artifacts for ACCP-FIPS are also released for
experimental purposes. This version of ACCP-FIPS uses
[fips-2022-11-02](https://github.com/aws/aws-lc/tree/fips-2022-11-02) branch of
AWS-LC at commit ID `993c6ff33a2d709ddc25d1557cd96261217bf1fd`.

### Minor changes
* Support HKDF [PR 310, 312]

## 2.2.0

### Minor changes
* Support AES-XTS [PR 306]
  * AesXts.kt shows how AES-XTS can be used.
* Serialization for EvpKeys [PR 304]

## 2.1.0

### Minor changes
* Support AlgorithmParameters for EC [PR 274]
* Support KeyGenerator for AES [PR 279]
* Register LibCryptoRng by default in non-FIPS mode [PR 286]
* Use FIPS approved API of AWS-LC for RSA key generation in FIPS mode [PR 301]
* Include AWS-LC's self tests as part of ACCP's self tests [PR 283]

### Patches
* Fixed bug in output buffer size check [PR 297]
* Improved the performance of AES-GCM [PRs 296, 298, 300, 302]
* Added code formatting and style checking to the build scripts [PRs 287, 292]
* Renamed branches on GitHub

## 2.0.0

### Overview
This is a new major release of ACCP. We provide build artifacts for Linux-x86
and Linux-aarch64, which can be accessed either from the release section on
Github, or via Maven Central.

This version uses [AWS-LC](https://github.com/awslabs/aws-lc/) instead of
OpenSSL (version 1.1.1j) as the underlying cryptographic library. The switch
provides advantages over the previous version of ACCP, such as improved
performance due to optimized assembly implementations of some cryptographic
algorithms in AWS-LC. These optimizations are beneficial for AWS Graviton users
as well as x86 based platforms; moreover, rigorous testing and formal
verification in AWS-LC’s development lifecycle reduces the risk of security
vulnerabilities.

This version is not backward compatible and the differences may affect your
application. Some major features, such as non-EC DSA and non-EC DH key exchange
algorithms, are removed. Other minor changes include, the implementation of the
SecureRandom relies on AWS-LC’s DRBG and the name is changed from
`NIST800-90A/AES-CTR-256` to `LibCryptoRng`. AWS-LC and OpenSSL are not 100% compatible.
We have tried to keep the incompatibilities hidden from ACCP users, and we will deal
with such scenarios case by case in the future.

### Major changes
* Support build and releases for Linux x86 and Linux aarch64
* Use [AWS-LC](https://github.com/awslabs/aws-lc/), [v1.4.0](https://github.com/awslabs/aws-lc/tree/v1.4.0), as the underlying cryptographic library
* Drop support for (non-EC) DSA signatures
* Drop support for (non-EC) Diffie-Hellman key exchange
* Drop support for `secp192r1`, as well as most other non-NIST "legacy" curves
* Drop RDRAND-seeded, AES-CTR SecureRandom implementation
* Add SecureRandom implementation backed by AWS-LC DRBG
* Add AES key wrapping (a.k.a. KWP mode of AES)
* Add RSA OAEP cipher padding over SHA2 hashes
* Add RSA PSS signature padding over SHA1 and SHA2 hashes

### Minor changes
* Add support for AES Ciphers with specific key sizes (GCM, no padding)
* Track the AWS-LC dependency as a git submodule instead of downloaded tarball
* Improving the [configuration](https://github.com/corretto/amazon-corretto-crypto-provider#configuration) and system properties that control ACCP’s behavior
* External integration tests now skip certificate validation for expired certificates; this is to work around external sites which may have allowed their certificates to expire [PR #190](https://github.com/corretto/amazon-corretto-crypto-provider/pull/189)
* Allows developers to run `clang-tidy` against the source by passing `-DUSE_CLANG_TIDY=true` to gradlew
   * Example: `./gradlew -DUSE_CLANG_TIDY=true build`
   * This may require deleting `build/cmake` prior to running [PR #191](https://github.com/corretto/amazon-corretto-crypto-provider/pull/191)
* Add `KeyFactory` implementations for RSA and EC keys. This also includes our own implementations of keys for the same algorithms [PR #132](https://github.com/corretto/amazon-corretto-crypto-provider/pull/132)
* Added `amazon-corretto-crypto-provider-jdk15.security` to support JDK15+
* Add support for MacOS builds for development
* Add TLS 1.3 to local integ tests
* Fix libaccp builds for GCC 4.1.2
* Load AWS-LC using RPATH, restrict its symbols into a local object group

### Patches
* Improve zeroization of DRBG output. [PR #162](https://github.com/corretto/amazon-corretto-crypto-provider/pull/162)
* Correctly reject non-empty `PSource.PSpecified` values for RSA-OAEP.

## 1.6.1
### Patches
* Fix an issue where a race condition can cause ACCP's MessageDigest hashing algorithms to return the same value for different inputs [PR #157](https://github.com/corretto/amazon-corretto-crypto-provider/pull/157)

## 1.6.0
### Breaking Change
In accordance with our [versioning policy](https://github.com/corretto/amazon-corretto-crypto-provider/blob/master/VERSIONING.rst),
this release contains a low-risk breaking change. For details please see the [1.5.0](#150) section of this document.
This change only impacts libraries that generate EC keys using the
[KeyPairGenerator.initialize(int keysize)](https://docs.oracle.com/javase/8/docs/api/java/security/KeyPairGenerator.html#initialize-int-)
method.

### Improvements
* Stricter guarantees about which curves are used for EC key generation. [PR #127](https://github.com/corretto/amazon-corretto-crypto-provider/pull/127)
* Reduce timing signal from trimming zeros of TLSPremasterSecrets from DH KeyAgreement. [PR #129](https://github.com/corretto/amazon-corretto-crypto-provider/pull/129)
* Reuse state in `MessageDigest` to decrease object allocation rate. [PR #131](https://github.com/corretto/amazon-corretto-crypto-provider/pull/131)
* Now uses [OpenSSL 1.1.1j](https://www.openssl.org/source/openssl-1.1.1j.tar.gz). [PR #145](https://github.com/corretto/amazon-corretto-crypto-provider/pull/145)
  (ACCP is not impacted by [CVE-2020-1971](https://www.openssl.org/news/secadv/20201208.txt), [CVE-2021-23841](https://www.openssl.org/news/secadv/20210216.txt), or [CVE-2021-23839](https://www.openssl.org/news/secadv/20210216.txt) as ACCP does not use or expose any of the relevant functionality.
  ACCP is not impacted by [CVE-2021-23840](https://www.openssl.org/news/secadv/20210216.txt) as ACCP does not use the relevant functionality under the affected conditions.)

### Patches
* Add version gating to some tests introduced in 1.5.0 [PR #128](https://github.com/corretto/amazon-corretto-crypto-provider/pull/128)
* More accurate output size estimates from `Cipher.getOutputSize()` [PR #138](https://github.com/corretto/amazon-corretto-crypto-provider/pull/138)
* Validate that `AesGcmSpi` receives a non-null key on init to prevent unnecessarily late NPE [PR #146](https://github.com/corretto/amazon-corretto-crypto-provider/pull/146)
* Gracefully handle calling `Cipher.doFinal()` without any input bytes in `RsaCipher` [PR #147](https://github.com/corretto/amazon-corretto-crypto-provider/pull/147)

## 1.5.0
### Breaking Change Warning
In accordance with our [versioning policy](https://github.com/corretto/amazon-corretto-crypto-provider/blob/master/VERSIONING.rst),
we post warnings of upcoming changes that might cause compatibility issues.
As always, we expect that these changes will not impact the vast majority of consumers and can be picked up automatically provided you have good unit and integration changes.

Starting in ACCP version 1.6.0, EC key pair generation will throw an `InvalidParameterException` if initialized to a keysize that is not in the following list.
For these explicit sizes (only), ACCP behavior is unchanged. ACCP selects the the "secp*r1" curve that corresponds to the value. (For these values, its also the corresponding NIST prime curve).

**Supported keysize values:**
* 192
* 224
* 256
* 384
* 521

This means that the following code will start failing because it requests a keysize that is not on the list.
```java
KeyPairGenerator kg = KeyPairGenerator.getInstance("EC");
kg.initialize(160); // Throws an InvalidParameterException
```

We are making this change because the "SunEC" provider does not document its curve selection process for sizes other than those listed above and does not promise that it will continue to use the same curve selection process.
Without a consistency guarantee, developers can't use
[KeyPairGenerator.initialize(int keysize)](https://docs.oracle.com/javase/8/docs/api/java/security/KeyPairGenerator.html#initialize-int-)
safely (regardless of whether ACCP is used or not).

**We strongly recommend using**
**[KeyPairGenerator.initialize(AlgorithmParameterSpec params)](https://docs.oracle.com/javase/8/docs/api/java/security/KeyPairGenerator.html#initialize-java.security.spec.AlgorithmParameterSpec-)**
**with**
**[ECGenParameterSpec](https://docs.oracle.com/javase/8/docs/api/java/security/spec/ECGenParameterSpec.html)**
**to generate EC keys.**

From versions 1.2.0 through 1.5.0, ACCP selects the corresponding "secp*r1" curve for any keysize requested.
For the explicit sizes listed above this matches the SunEC behavior.
For other sizes, there are no documented guarantees of the SunEC behavior.

### Improvements
* Now uses [OpenSSL 1.1.1g](https://www.openssl.org/source/openssl-1.1.1g.tar.gz). [PR #108](https://github.com/corretto/amazon-corretto-crypto-provider/pull/108)
* Adds support for running a single test from the command line with the following syntax: [PR #113](https://github.com/corretto/amazon-corretto-crypto-provider/pull/113)

  `./gradlew single_test -DSINGLE_TEST=<Fully Qualified Classname>`

  For example: `./gradlew single_test -DSINGLE_TEST=com.amazon.corretto.crypto.provider.test.EcGenTest`

  You may need to do a clean build when changing tests.

### Patches
* Ensure unauthenticated plaintext is not released through either [Cipher.doFinal(byte[], int, int, byte[], int)](https://docs.oracle.com/javase/9/docs/api/javax/crypto/Cipher.html#doFinal-byte:A-int-int-byte:A-int-) or [Cipher.doFinal(ByteBuffer, ByteBuffer)](https://docs.oracle.com/javase/9/docs/api/javax/crypto/Cipher.html#doFinal-java.nio.ByteBuffer-java.nio.ByteBuffer-). [PR #123](https://github.com/corretto/amazon-corretto-crypto-provider/pull/123)
* Better handle HMAC keys with a `null` format. [PR #124](https://github.com/corretto/amazon-corretto-crypto-provider/pull/124)
* Throw `IllegalBlockSizeException` when attempting RSA encryption/decryption on data larger than the keysize. [PR #122](https://github.com/corretto/amazon-corretto-crypto-provider/pull/122)

### Maintenance
* Upgrade tests to JUnit5. [PR #111](https://github.com/corretto/amazon-corretto-crypto-provider/pull/111)
* Upgrade BouncyCastle test dependency 1.65. [PR #110](https://github.com/corretto/amazon-corretto-crypto-provider/pull/110)
* Add version gating to P1363 Format tests. [PR #112](https://github.com/corretto/amazon-corretto-crypto-provider/pull/112)
* Re-add support for very old x86_64 build-chains. [PR #112](https://github.com/corretto/amazon-corretto-crypto-provider/pull/112)

## 1.4.0
### Improvements
* Now uses [OpenSSL 1.1.1f](https://www.openssl.org/source/openssl-1.1.1f.tar.gz). [PR #97](https://github.com/corretto/amazon-corretto-crypto-provider/pull/97)
* **EXPERIMENTAL** support for aarch64 added. [PR #99](https://github.com/corretto/amazon-corretto-crypto-provider/pull/99)

### Maintenance
* Test code reuses instances of `SecureRandom` for better efficiency on platforms with slow entropy. [PR #96](https://github.com/corretto/amazon-corretto-crypto-provider/pull/96)

## 1.3.1

### Maintenance
* Add timestamping to signed jars. [PR #85](https://github.com/corretto/amazon-corretto-crypto-provider/pull/85)
* Create the `Janitor` in the `Loader` so that it gets a more logical and consistent `ThreadGroup`. [PR #87](https://github.com/corretto/amazon-corretto-crypto-provider/pull/87)
* Signed with new JCE signing certificate

## 1.3.0

### Improvements
* Now supports ECDSA signatures in IEEE P1363 Format. (Also known as "raw" or "plain".) [PR #75](https://github.com/corretto/amazon-corretto-crypto-provider/pull/75)
* Now allows cloning of `Mac` objects. [PR #78](https://github.com/corretto/amazon-corretto-crypto-provider/pull/78)

### Maintenance
* You can disable parallel execution of tests by setting the `ACCP_TEST_PARALLEL` environment variable to `false`

## 1.2.0

### Improvements
* Now uses [OpenSSL 1.1.1d](https://www.openssl.org/source/openssl-1.1.1d.tar.gz). [PR #60](https://github.com/corretto/amazon-corretto-crypto-provider/pull/60)

### Patches
* Detects stuck AMD Ryzen RDRAND and correctly treats as an error [PR #67](https://github.com/corretto/amazon-corretto-crypto-provider/pull/67)
* When initialized with an `int`,`KeyPairGenerator` for "EC" keys now always uses "secp*r1" curves.
  This matches the behavior of SunEC.
  **This changes the curves selected for 192 from secp192k1 to secp192r1/P-192, and curves selected for 256 from secp256k1 to secp256r1/P-256.**
  [PR #68](https://github.com/corretto/amazon-corretto-crypto-provider/pull/68)

### Maintenance
* The test output now contains a prefix indication whether the suite will fail. [PR #63](https://github.com/corretto/amazon-corretto-crypto-provider/pull/63)
* You can disable colored test output by setting the `ACCP_TEST_COLOR` environment variable to `false` [PR #64](https://github.com/corretto/amazon-corretto-crypto-provider/pull/64)

## 1.1.1

### Patches
* `amazon-corretto-crypto-provider.security` updated to work on both JDK8 and JDK9+ [PR #49](https://github.com/corretto/amazon-corretto-crypto-provider/pull/49)
* Improved performance of single-byte handling in message digests. [PR #53](https://github.com/corretto/amazon-corretto-crypto-provider/pull/53) and [PR #54](https://github.com/corretto/amazon-corretto-crypto-provider/pull/54)

### Maintenance
* Support using a different JDK for testing via the `TEST_JAVA_HOME` JVM property [PR #50](https://github.com/corretto/amazon-corretto-crypto-provider/pull/50)
* Clarify licensing [PR #55](https://github.com/corretto/amazon-corretto-crypto-provider/pull/55)

## 1.1.0

### Improvements
* Now supports DH key agreement for more than two parties.

### Patches
* Reject RSA key generation shorter than 512 bits
* Fix incorrect exception when SunJSSE validates RSA signatures backed by ACCP RSA
* Make the provider actually serializable to keep JTREG happy
* Moved property and resource access to inside PrivilegedAction blocks
* Throw `InvalidKeyException` when KeyAgreement and Signature gets `null` keys
* Throw `SignatureException` on corrupted signatures as required by the JCA/JCE

### Maintenance
* Changed logging level to eliminate output under normal usage.

## 1.0.4
### Maintenance
* Fix Java heap space issues in unit tests

## 1.0.3

### Patches
* Fix performance issue caused by always clearing the OpenSSL error stack
* Correctly clear OpenSSL error stack in failed signature verification

### Maintenance
* Make coverage fail if OpenSSL error stack isn't clean
* Consolidate version information to single location
* Improve docs
