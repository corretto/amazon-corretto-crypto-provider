// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package com.amazon.corretto.crypto.provider;

import java.security.InvalidAlgorithmParameterException;

/**
 * Supported HPKE suites, their lengths, and their availability in the linked AWS-LC. The lengths
 * are fixed by the suites' standards: RFC 9180 for the AEAD tag, FIPS 203 and draft-ietf-hpke-pq
 * for the ML-KEM public key, seed, and encapsulation.
 */
enum HpkeSuite {
  ML_KEM_768_HKDF_SHA256_AES_128_GCM(
      HpkeSpec.ML_KEM_768_HKDF_SHA256_AES_128_GCM, 1184, 64, 1088, 16),
  ML_KEM_1024_HKDF_SHA384_AES_256_GCM(
      HpkeSpec.ML_KEM_1024_HKDF_SHA384_AES_256_GCM, 1568, 64, 1568, 16);

  static {
    // Availability comes from the linked AWS-LC, independently of JDK version and ML-KEM service
    // registration. Without the native library, no suite is available. FIPS builds (other than
    // experimental FIPS) expose none: AWS-LC implements HPKE outside its FIPS module boundary.
    // TODO: drop the FIPS exclusion if AWS-LC-FIPS moves HPKE into the module boundary.
    if (Loader.IS_AVAILABLE && (!Loader.FIPS_BUILD || Loader.EXPERIMENTAL_FIPS_BUILD)) {
      for (final HpkeSuite suite : values()) {
        suite.available = nativeIsAvailable(suite.kemId, suite.kdfId, suite.aeadId);
      }
    }
  }

  /** Whether the AWS-LC this library was compiled against provides the suite. */
  private static native boolean nativeIsAvailable(int kemId, int kdfId, int aeadId);

  final int kemId;
  final int kdfId;
  final int aeadId;
  private final HpkeSpec spec;
  private final int publicKeyLength;
  private final int privateKeyLength;
  private final int encLength;
  private final int aeadOverhead;
  // Written once, by the static initializer above, and only for available suites.
  private boolean available;

  HpkeSuite(
      final HpkeSpec spec,
      final int publicKeyLength,
      final int privateKeyLength,
      final int encLength,
      final int aeadOverhead) {
    this.spec = spec;
    this.kemId = spec.kem_id();
    this.kdfId = spec.kdf_id();
    this.aeadId = spec.aead_id();
    this.publicKeyLength = publicKeyLength;
    this.privateKeyLength = privateKeyLength;
    this.encLength = encLength;
    this.aeadOverhead = aeadOverhead;
  }

  boolean isAvailable() {
    return available;
  }

  HpkeSpec spec() {
    return spec;
  }

  int publicKeyLength() {
    return publicKeyLength;
  }

  int privateKeyLength() {
    return privateKeyLength;
  }

  int encLength() {
    return encLength;
  }

  int aeadOverhead() {
    return aeadOverhead;
  }

  // Provider registration follows suite availability, including its FIPS exclusion.
  static boolean anyAvailable() {
    for (final HpkeSuite suite : values()) {
      if (suite.available) {
        return true;
      }
    }
    return false;
  }

  /**
   * Returns the curated suite named by the ids if the linked AWS-LC provides it.
   *
   * @throws InvalidAlgorithmParameterException if the suite is not curated, or is curated but not
   *     provided by the linked AWS-LC
   */
  static HpkeSuite require(final int kemId, final int kdfId, final int aeadId)
      throws InvalidAlgorithmParameterException {
    for (final HpkeSuite suite : values()) {
      if (suite.kemId == kemId && suite.kdfId == kdfId && suite.aeadId == aeadId) {
        if (!suite.available) {
          throw new InvalidAlgorithmParameterException(
              "HPKE suite " + describe(kemId, kdfId, aeadId) + " is not available in this build");
        }
        return suite;
      }
    }
    throw new InvalidAlgorithmParameterException(
        "Unsupported HPKE suite " + describe(kemId, kdfId, aeadId));
  }

  static String describe(final int kemId, final int kdfId, final int aeadId) {
    return String.format("(kem_id=0x%04x, kdf_id=0x%04x, aead_id=0x%04x)", kemId, kdfId, aeadId);
  }
}
