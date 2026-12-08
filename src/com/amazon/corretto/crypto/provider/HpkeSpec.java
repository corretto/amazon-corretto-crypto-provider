// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package com.amazon.corretto.crypto.provider;

import java.security.InvalidAlgorithmParameterException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Objects;

/**
 * Parameters for ACCP's {@code HPKE} Cipher and KeyPairGenerator: an RFC 9180 base-mode suite,
 * optional {@code info}, and the sender's KEM encapsulation for the recipient.
 *
 * <p>The supported suites have named constants with empty {@code info} and no encapsulation:
 *
 * <ul>
 *   <li>{@link #ML_KEM_768_HKDF_SHA256_AES_128_GCM}
 *   <li>{@link #ML_KEM_1024_HKDF_SHA384_AES_256_GCM}
 * </ul>
 *
 * <p>Suite support depends on the linked AWS-LC, is absent in ACCP-FIPS, and is checked when a
 * Cipher or KeyPairGenerator is initialized, or a key is imported with {@code fromEncoded}. PSK and
 * auth modes are unsupported. JDK 26's {@code javax.crypto.spec.HPKEParameterSpec} is not accepted.
 *
 * <p>Instances are immutable, so the constants are safe to share. Byte arrays are copied on the way
 * in and on the way out.
 */
public final class HpkeSpec implements AlgorithmParameterSpec {

  /** KEM id for ML-KEM-768 (draft-ietf-hpke-pq). */
  public static final int KEM_ML_KEM_768 = 0x0041;

  /** KEM id for ML-KEM-1024 (draft-ietf-hpke-pq). */
  public static final int KEM_ML_KEM_1024 = 0x0042;

  /** KDF id for HKDF-SHA256 (RFC 9180). */
  public static final int KDF_HKDF_SHA256 = 0x0001;

  /** KDF id for HKDF-SHA384 (RFC 9180). */
  public static final int KDF_HKDF_SHA384 = 0x0002;

  /** AEAD id for AES-128-GCM (RFC 9180). */
  public static final int AEAD_AES_128_GCM = 0x0001;

  /** AEAD id for AES-256-GCM (RFC 9180). */
  public static final int AEAD_AES_256_GCM = 0x0002;

  /** ML-KEM-768, HKDF-SHA256, AES-128-GCM; base mode, empty info. */
  public static final HpkeSpec ML_KEM_768_HKDF_SHA256_AES_128_GCM =
      of(KEM_ML_KEM_768, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

  /** ML-KEM-1024, HKDF-SHA384, AES-256-GCM (the CNSA 2.0 algorithms); base mode, empty info. */
  public static final HpkeSpec ML_KEM_1024_HKDF_SHA384_AES_256_GCM =
      of(KEM_ML_KEM_1024, KDF_HKDF_SHA384, AEAD_AES_256_GCM);

  private final int kemId;
  private final int kdfId;
  private final int aeadId;
  private final byte[] info;
  private final byte[] encapsulation;

  private HpkeSpec(
      final int kemId,
      final int kdfId,
      final int aeadId,
      final byte[] info,
      final byte[] encapsulation) {
    this.kemId = kemId;
    this.kdfId = kdfId;
    this.aeadId = aeadId;
    this.info = info;
    this.encapsulation = encapsulation;
  }

  /**
   * Creates a spec for the suite named by the three ids, with empty {@code info} and no
   * encapsulation. Whether ACCP supports the suite is checked at initialization, not here.
   *
   * @param kem_id the KEM id
   * @param kdf_id the KDF id
   * @param aead_id the AEAD id
   * @return the base-mode suite parameters
   * @throws IllegalArgumentException if any id is outside {@code [0, 65535]}
   */
  public static HpkeSpec of(final int kem_id, final int kdf_id, final int aead_id) {
    return create(kem_id, kdf_id, aead_id, null, null);
  }

  /**
   * Copies {@code info} and {@code encapsulation}; unlike {@link #withInfo}, accepts an empty
   * {@code info}. A null {@code info} means empty; a null {@code encapsulation} means none.
   */
  private static HpkeSpec create(
      final int kemId,
      final int kdfId,
      final int aeadId,
      final byte[] info,
      final byte[] encapsulation) {
    checkId("kem_id", kemId);
    checkId("kdf_id", kdfId);
    checkId("aead_id", aeadId);
    return new HpkeSpec(
        kemId,
        kdfId,
        aeadId,
        info == null || info.length == 0 ? Utils.EMPTY_ARRAY : info.clone(),
        encapsulation == null ? null : encapsulation.clone());
  }

  /**
   * Returns {@code params} as an {@code HpkeSpec} without checking suite support; see {@link
   * HpkeSuite#require}.
   *
   * @throws InvalidAlgorithmParameterException if {@code params} is null or not an {@code HpkeSpec}
   */
  static HpkeSpec from(final AlgorithmParameterSpec params)
      throws InvalidAlgorithmParameterException {
    if (params == null) {
      throw new InvalidAlgorithmParameterException("An HpkeSpec must be provided");
    }
    if (!(params instanceof HpkeSpec)) {
      throw new InvalidAlgorithmParameterException(
          "Unsupported params type: " + params.getClass().getName());
    }
    return (HpkeSpec) params;
  }

  private static void checkId(final String name, final int id) {
    if (id < 0 || id > 0xFFFF) {
      throw new IllegalArgumentException(name + " must be in [0, 65535]: " + id);
    }
  }

  /**
   * Returns a copy with the given {@code info}. Empty info is already the default and is rejected.
   * The input array is defensively copied.
   *
   * @param info the nonempty context info
   * @return a spec with the given info and all other parameters unchanged
   * @throws NullPointerException if {@code info} is null
   * @throws IllegalArgumentException if {@code info} is empty
   */
  public HpkeSpec withInfo(final byte[] info) {
    Objects.requireNonNull(info, "info must not be null");
    if (info.length == 0) {
      throw new IllegalArgumentException("info is empty");
    }
    return new HpkeSpec(kemId, kdfId, aeadId, info.clone(), encapsulation);
  }

  /**
   * Returns a copy with the sender's KEM encapsulation ({@code enc}), defensively copying the input
   * array.
   *
   * @param encapsulation the sender's KEM encapsulation
   * @return a spec with the given encapsulation and all other parameters unchanged
   * @throws NullPointerException if {@code encapsulation} is null
   */
  public HpkeSpec withEncapsulation(final byte[] encapsulation) {
    Objects.requireNonNull(encapsulation, "encapsulation must not be null");
    return new HpkeSpec(kemId, kdfId, aeadId, info, encapsulation.clone());
  }

  /**
   * Returns the KEM id.
   *
   * @return the KEM id
   */
  public int kem_id() {
    return kemId;
  }

  /**
   * Returns the KDF id.
   *
   * @return the KDF id
   */
  public int kdf_id() {
    return kdfId;
  }

  /**
   * Returns the AEAD id.
   *
   * @return the AEAD id
   */
  public int aead_id() {
    return aeadId;
  }

  /**
   * Returns a copy of {@code info}; an empty array if none was set.
   *
   * @return a defensive copy of the context info
   */
  public byte[] info() {
    return info.clone();
  }

  /**
   * Returns a copy of the KEM encapsulation, or null if none was set.
   *
   * @return a defensive copy of the encapsulation, or null
   */
  public byte[] encapsulation() {
    return encapsulation == null ? null : encapsulation.clone();
  }

  // Internal accessors avoid copies; callers must not modify the returned arrays.
  byte[] infoInternal() {
    return info;
  }

  byte[] encapsulationInternal() {
    return encapsulation;
  }

  /** Compares suite ids, {@code info}, and encapsulation by value. */
  @Override
  public boolean equals(final Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof HpkeSpec)) {
      return false;
    }
    final HpkeSpec other = (HpkeSpec) obj;
    return kemId == other.kemId
        && kdfId == other.kdfId
        && aeadId == other.aeadId
        && Arrays.equals(info, other.info)
        && Arrays.equals(encapsulation, other.encapsulation);
  }

  /** Returns a hash of the suite ids, {@code info}, and encapsulation. */
  @Override
  public int hashCode() {
    int result = kemId;
    result = 31 * result + kdfId;
    result = 31 * result + aeadId;
    result = 31 * result + Arrays.hashCode(info);
    result = 31 * result + Arrays.hashCode(encapsulation);
    return result;
  }

  /**
   * Returns suite ids and the lengths of {@code info} and encapsulation, without their contents.
   */
  @Override
  public String toString() {
    return String.format(
        "HpkeSpec{kem_id=0x%04x, kdf_id=0x%04x, aead_id=0x%04x, info=%d bytes,"
            + " encapsulation=%s}",
        kemId,
        kdfId,
        aeadId,
        info.length,
        encapsulation == null ? "none" : encapsulation.length + " bytes");
  }
}
