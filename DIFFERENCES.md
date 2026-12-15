# Important Differences
The [JCA/JCE](https://docs.oracle.com/en/java/javase/11/security/java-cryptography-architecture-jca-reference-guide.html) specification does not completely define all behaviors of a given provider.
Although the Amazon Corretto Crypto Provider (ACCP) is fully compliant with the JCE, its behavior differs from the behavior of the default Java providers in several ways.
The following list of behavioral differences is not exhaustive, but is intended to capture the most important differences.

Despite these differences, ACCP remains a drop-in replacement for the vast majority of Java applications and doesn't change the application behavior, other than improving its performance.

# Behavior Changes
These differences are those most likely to be noticed by a consuming application. You might need to make minor changes to accommodate them.

## SignatureException
The official documentation does not fully specify when the [Signature](https://docs.oracle.com/javase/8/docs/api/java/security/Signature.html) object is expected to throw a [SignatureException](https://docs.oracle.com/javase/8/docs/api/java/security/SignatureException.html).
Having multiple different ways to reject a signature (such as `signature.verify() == false` and throwing a `SignatureException`) is an anti-pattern and we should try to avoid it.
ACCP throws a `SignatureException` from `Signature.verify()` only when not throwing would introduce compatibility issues (such as with the [JCK](https://en.wikipedia.org/wiki/Technology_Compatibility_Kit#TCK_for_the_Java_platform).)
Currently, ACCP will throw a `SignatureException` only when verifying an EDSA signature that is not properly encoded or an RSA signature which is an invalid length.
In all other cases, ACCP will return `false` from `Signature.verify()` when given an invalid signature.
This is different from the default OpenJDK implementation, which also inspects the inner structure of RSA signatures and rejects them with a `SignatureException` if they are improperly encoded.
ACCP follows the guidance provided in [PKCS #1 section 8.2.2](https://tools.ietf.org/html/rfc8017#section-8.2.2) in that it does not parse the inner structure but, instead, does a binary comparison against the expected value.

For this reason, regardless of whether you use ACCP or not, we recommend the following structure for signature verification:
```java
    Signature signatureObject = Signature.getInstance(SIGNATURE_ALGORITHM);
    signatureObject.initVerify(publicKey);
    signatureObject.update(messageToVerify);
    boolean signatureValid = false;
    try {
        signatureValid = signatureObject.verify(signature);
    } catch (final SignatureException ex) {
        signatureValid = false;
    }
```

## Default asymmetric key sizes
The result of calling `KeyPairGenerator.getInstance()` is defined as being configured to generate reasonable asymmetric keys.
The exact value of this default configuration is not defined and is permitted to change.
(For example, in March of 2022, the OpenJDK [changed the default key sizes](https://github.com/openjdk/jdk/commit/313bc7f64f69d8f352d495d2c35bea62aca910e4) for several algorithms including RSA and EC for JDK19+.
Neither the old nor new sizes match the default that BouncyCastle uses for EC.)
ACCP cannot make any promises that its default key sizes match the defaults of *any* JDK version or other provider.

Because no providers have guarantees around the uninitialized behavior of `KeyPairGenerators` it is generally fragile for your application to use a `KeyPairGenerator` without initialization.
For this reason, even if you don't use ACCP, we recommend that you always call the [KeyPairGenerator.initialize(AlgorithmParameterSpec params)](https://docs.oracle.com/javase/8/docs/api/java/security/KeyPairGenerator.html#initialize-java.security.spec.AlgorithmParameterSpec-) prior to generating a key pair.

## Supported RSA key sizes for generation.
Aws-lc (our underlying cryptographic implementation) does not support generating arbitrary RSA key sizes.
Specifically, it requires that [bit-lengths are a multiple of 128](https://github.com/aws/aws-lc/blob/25260d785f6e2eaf3c5f5dce83cf92c272f0a8b1/crypto/fipsmodule/rsa/rsa_impl.c#L1168-L1171).
For better compatibility with applications, when in *non-FIPS mode*, ACCP will round bit-lengths up to the nearest multiple of 128.
This way we will not throw exceptions at runtime and will give our callers at least as much security as requested.
This is different from the default JDK provider which will attempt to generate a key of the exact requested bit-length.
In FIPS mode will will only return keys of the exact requested length.

## Elliptic Curve KeyPairGeneration by curve size
Neither the JCE nor the default OpenJDK provider for Elliptic Curve Cryptography (SunEC) specify the effect of calling `KeyPairGenerator.initialize(int keysize)` with an arbitrary value.
This behavior is fully specified only for values of 192, 224, 256, 384, and 521.
This means that applications cannot depend on receiving a specific curve for any other value. Also, the application might encounter compatibility issues if SunEC ever changes its behavior or if the application changes to a different JCE provider.
In ACCP (after version 1.5.0), the `KeyPairGenerator.initialize(int keysize)` method fails with an `InvalidParameterException` for `keysize` values other than 192, 224, 256, 384, and 521.

For this reason, even if you don't use ACCP, we recommend that you use only the [KeyPairGenerator.initialize(AlgorithmParameterSpec params)](https://docs.oracle.com/javase/8/docs/api/java/security/KeyPairGenerator.html#initialize-java.security.spec.AlgorithmParameterSpec-) method with an [ECGenParameterSpec](https://docs.oracle.com/javase/8/docs/api/java/security/spec/ECGenParameterSpec.html) to generate EC keys.
This construction is safe for all known JCE providers and is expected to remain safe even if the behavior of a provider changes.

For more information, see the [changelog](./CHANGELOG.md) notes for version 1.5.0.

## Cipher.getOutputSize() for AES-GCM
ACCP might overestimate the amount of space needed when encrypted with `AES/GCM/NoPadding` on versions prior to 1.6.0.
While this is compliant with the JCE (which [permits overestimation](https://docs.oracle.com/javase/8/docs/api/javax/crypto/Cipher.html#getOutputSize-int-)) it has caused confusion for some developers.

## SecureRandom is never deterministic
Some implementation of `SecureRandom` (such as `SHA1PRNG`, provided by the default OpenJDK cryptographic providers) can operate deterministically if `SecureRandom.setSeed(byte[])` is called prior to any other methods.
This behavior allows for insecure seeding and might make the application less secure if it requires the `SecureRandom` instance to provide secure entropy (such as for cryptographic use).
The `SecureRandom` implementation provided by ACCP automatically seeds itself upon creation and cannot be used in a deterministic manner.
This change is relevant only to systems that need deterministic behavior based on a seed, such as in some simulations.
Systems that need deterministic behavior should not use an ACCP implementation of `SecureRandom`. They should select an implementation/algorithm that specifically meets their needs.

## SecureRandom uses thread local state internally
To avoid the costs of both RNG initialization and thread contention, ACCP maintains a single internal instance of SecureRandom for each thread.
Any time an instance of `SecureRandom` is used, ACCP routes the requests to the appropriate backing instance for the calling thread.
Because the output of calls to `SecureRandom` is computationally indistinguishable from actual random data, this implementation detail has no impact on callers other than improving performance.

## NONEwithRSA pre-hashed signature
ACCP's NONEwithRSA differs from Sun and BouncyCastle's `NONEwithRSA` in the following ways:

- **One-shot semantics.** The complete digest must be provided in a single `update()` call. Byte-by-byte and incremental updates are not supported. Calling `update(byte)` always throws `SignatureException`.

## RSASSA-PSS Signature parameters may not be updated in-flight
To prevent callers from corrupting their signatures, we forbid them from updating a Signature's PSSParameterSpec while they are still updating a Signature object. Once the Signature has been updated, it must be reset, `sign()`'d, or `verify`'d before the PSS parameters may be updated. If a caller attempts to call `Signature.setParameter(...)` while a Signature instance has buffered data, we will throw an `IllegalStateException`.

## ML-KEM ignores caller-supplied SecureRandom
For ML-KEM key generation (`KeyPairGenerator`) and KEM encapsulation (`KEM.newEncapsulator`), ACCP accepts but ignores any caller-supplied `SecureRandom`; AWS-LC always draws ML-KEM randomness from its own DRBG. Passing a custom `SecureRandom` (for example to force a specific entropy source) has no effect on these operations. This includes `KeyPairGenerator.initialize(-1, random)`, which ACCP accepts (as SunJCE does) without changing the parameter set.

## ML-DSA ignores caller-supplied SecureRandom
For ML-DSA key generation (`KeyPairGenerator`) and signing (`Signature.initSign(PrivateKey, SecureRandom)`), ACCP accepts but ignores any caller-supplied `SecureRandom`; AWS-LC always draws ML-DSA randomness from its own DRBG. This includes `KeyPairGenerator.initialize(-1, random)`, which ACCP accepts (as SUN does) without changing the parameter set. As a result, a deterministic `SecureRandom` does not produce deterministic ML-DSA keys or signatures.

## HPKE differs from JDK 26's HPKE Cipher

ACCP's `HPKE` Cipher and KeyPairGenerator are not interchangeable with JDK 26's `HPKE` Cipher.
ACCP accepts only its own `HpkeSpec`, on JDK 8+, for ML-KEM-768 and ML-KEM-1024 base-mode suites.
JDK 26's `javax.crypto.spec.HPKEParameterSpec` is rejected with `InvalidAlgorithmParameterException`.
Classical DHKEM, PSK/auth modes, and secret export are unsupported.

ACCP requires suite-bound `HpkePublicKey` and `HpkePrivateKey` objects with `RAW` encodings
(public key bytes or a 64-byte private seed), and an explicitly initialized `HPKE` KeyPairGenerator.
SunJCE uses the KEM's generator; JDK 26 has no standard ML-KEM HPKE key type. Keys and parameters
do not work across providers. ACCP registers the Cipher under the same `HPKE` name as SunJCE but
only for ACCP's `HpkeKey` classes, so initializing it with a JDK key selects SunJCE.

ACCP buffers messages until `doFinal`; encryption `update` returns no output, while SunJCE returns
ciphertext. Caller-supplied `SecureRandom` is ignored in favor of AWS-LC's DRBG.

ACCP advances the sequence number only when a message is sealed or opened successfully, as RFC 9180
specifies. A failed open or a `ShortBufferException` leaves the context ready to retry the same
message. SunJCE advances the sequence number before the AEAD operation, so the same failure consumes
a sequence number there.

See [HPKE Considerations](./README.md#hpke-considerations) for usage and API links.

# Extensions
Applications are unlikely to directly encounter any of these changes but may choose to take advantage of them.

## AES-GCM-SIV enforces a fixed 12-byte nonce and 128-bit tag length
`AES/GCM-SIV/NoPadding` accepts either
[GCMParameterSpec](https://docs.oracle.com/javase/8/docs/api/javax/crypto/spec/GCMParameterSpec.html)
or [IvParameterSpec](https://docs.oracle.com/javase/8/docs/api/javax/crypto/spec/IvParameterSpec.html)
to supply the nonce. In both cases the nonce must be exactly 12 bytes, as required by
[RFC 8452](https://www.rfc-editor.org/rfc/rfc8452). When using `GCMParameterSpec`, the tag
length must be 128 bits — any other value throws `InvalidAlgorithmParameterException`. When using
`IvParameterSpec`, the 128-bit tag length is implicit (it is the only tag length supported).
Only 128-bit and 256-bit AES keys are supported; 192-bit keys will throw `InvalidKeyException`.

## AES-GCM-SIV tolerates nonce reuse
`AES/GCM-SIV/NoPadding` does not throw when the same key and nonce are reused across multiple
`Cipher.init()` calls. This is intentional — nonce-misuse resistance is the primary design goal of
AES-GCM-SIV ([RFC 8452](https://www.rfc-editor.org/rfc/rfc8452)). While reuse degrades
confidentiality guarantees, it does not compromise authenticity.
This differs from `AES/GCM/NoPadding`, which throws `InvalidAlgorithmParameterException` on
key+nonce reuse.

## AES-GCM supports IvParameterSpec
ACCP allows use of [IvParameterSpec](https://docs.oracle.com/javase/8/docs/api/javax/crypto/spec/IvParameterSpec.html) when calling [Cipher.init()](https://docs.oracle.com/javase/8/docs/api/javax/crypto/Cipher.html#init-int-java.security.Key-java.security.spec.AlgorithmParameterSpec-).
This is equivalent to using a [GCMParameterSpec](https://docs.oracle.com/javase/8/docs/api/javax/crypto/spec/GCMParameterSpec.html) with the same IV value and a tag length of 128 bits.
By supporting the same ParameterSpec as other ciphers (such as `AES/CBC/PKCS5Padding`, which should not be used as it is no longer secure), ACCP makes it easier to migrate to the secure choice of `AES/GCM/NoPadding`.
(This behavior is identical to how [BouncyCastle](https://bouncycastle.org/java.html) treats `IvParameterSpec` when used with AES-GCM.)

## AES-KWP restricted support for IvParameterSpec

While JCE allows for callers to [explicitly specify alternate IV values in AES KWP](https://github.com/corretto/corretto-17/blob/4922f0805033d2f4a872add164f05320ef1592d3/src/java.base/share/classes/com/sun/crypto/provider/KeyWrapCipher.java#L637-L639), AWS-LC does not, so neither does ACCP. AWS-LC is responseible for determing the value of the AIV as described [here in RFC 5649](ACCP restricts KWP's IV to the constant 4-byte value described [here](https://datatracker.ietf.org/doc/html/rfc5649#section-3).

## KeyAgreement supports reuse without reinitialization
ACCP permits reuse of a [KeyAgreement](https://docs.oracle.com/javase/8/docs/api/javax/crypto/KeyAgreement.html) object without calling `.init()` more than once.
This results in better performance for Static-Ephemeral key agreement protocols.

## AES is supported as a target key type for all KeyAgreement algorithms and supports an explicit size
[KeyAgreement.generateSecret(String)](https://docs.oracle.com/javase/8/docs/api/javax/crypto/KeyAgreement.html#generateSecret-java.lang.String-) can be called with an input of "AES" for all Key Agreement algorithms.
(The default Java implementation does not support "AES" as input with "ECDH" key agreement.)
If "AES" is passed to this method, ACCP returns the largest possible AES key corresponding to the agreed secret.
Alternatively, you can request an AES key of a particular size by appending the size (in bits) surrounded by brackets to this string.
(Ex: "AES[128]" or "AES[256]")
This returns a key of the requested strength or an `InvalidKeyException` if the agreed secret is not long enough for the requested AES key length.
(This method of specifying key size is identical to the way [BouncyCastle](https://bouncycastle.org/java.html) specifies key size for `KeyAgreement.generateSecret(String)`.)

## EC Key Equality For Truncated Keys on OpenJDK 10

The SunEC provider in OpenJDK10 [has a bug](https://github.com/openjdk/jdk10u/blob/master/src/jdk.crypto.ec/share/classes/sun/security/ec/ECPrivateKeyImpl.java#L94) that causes EC keys with 0-valued leading or trailing bytes to be truncated below their standard size.
This bug is particularly significant for 521-bit EC keys. Because such keys have only a single bit in the most-significant byte, there is a 50% chance of the leading byte being zero.
Presumably it also affects other key orders, but with much lower probability. For orders divisible by 8, the probability of a leading or trailing byte being zero is only 2\*(1/256) = 1/128.
This bug was [fixed](https://github.com/openjdk/jdk11u/commit/eb894e22233a26111c096a7833f23fd7b1f7630f#diff-79d013d90386a4e617702723d7579887196260686b4ec06645b64ad08b00ffd6L94) and backported [to OpenJDK11](https://github.com/openjdk/jdk11u/blob/master/src/jdk.crypto.ec/share/classes/sun/security/ec/ECPrivateKeyImpl.java#L118-L125) and [to OpenJDK8](https://github.com/openjdk/jdk8u/blob/master/jdk/src/share/classes/sun/security/ec/ECPrivateKeyImpl.java#L124) (as well as [corretto 8](https://github.com/corretto/corretto-8/blob/develop/jdk/src/share/classes/sun/security/ec/ECPrivateKeyImpl.java#L123-L136) and up). However, it was not backported to JDK10 because JDK10 is End-of-Life'd (EoL'd).

Under this bug, OpenJDK will represent some EC keys' private value `s` with non-standard byte array lengths.
ACCP always uses the standard byte array length (i.e. the maximum number of bytes a key of that order can occupy).
Because both [ACCP](https://github.com/corretto/amazon-corretto-crypto-provider/blob/main/src/com/amazon/corretto/crypto/provider/EvpKey.java#L123-L153) and [OpenJDK](https://github.com/openjdk/jdk10/blob/master/src/java.base/share/classes/sun/security/pkcs/PKCS8Key.java#L411-L423) determine equality by comparing DER encoding byte-by-byte, under this bug some JDK10 keys with an `s` value numerically equivalent to those of ACCP will be considered unequal.
Given that this bug is only present in JDK10 (and notably not in _any_ Corretto version, nor more recent OpenJDK versions), and that OpenJDK10 is EoL'd and should be migrated away from, this incompatibility is acceptable.

## AES-CBC PKCSPadding output buffer requirements

Proper decryption of PKCS5Padding and PKCS7Padding ciphertexts requires the implementation to withhold the final block
of plaintext until a `doFinal` call in order to properly remove the padding bytes from the output. In AWS-LC, this
final block of plaintext is temporarily written to the output buffer before it is cached in its internal context and
the reported output is truncated by the block size ([code reference](https://github.com/aws/aws-lc/blob/9dbc62b2d3b0d5a2dee297e7598dc83c0d66e4d3/crypto/fipsmodule/cipher/cipher.c#L466)).
This requires AWS-LC callers to provide an output buffer large enough to hold the expected plaintext and one additional
block for decrypting the final block. ACCP exposes this to its callers [here](https://github.com/corretto/amazon-corretto-crypto-provider/blob/4db841b3dbcb8d841c60c6cdd666a5c07f77c06e/src/com/amazon/corretto/crypto/provider/AesCbcSpi.java#L395-L397)
and requires that `Cipher` callers provide an output buffer whose size matches the required size returned by
`getOutputSize`. Failure to meet the output buffer size specified by `getOutputSize` in ACCP will result in a
`ShortBufferException` being thrown.

In SunJCE, the final block is cached and processed without the need for additional buffer space provided by the caller.
