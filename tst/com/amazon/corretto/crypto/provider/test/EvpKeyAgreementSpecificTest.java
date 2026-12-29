// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package com.amazon.corretto.crypto.provider.test;

import static com.amazon.corretto.crypto.provider.test.TestUtil.NATIVE_PROVIDER;
import static com.amazon.corretto.crypto.provider.test.TestUtil.assertThrows;
import static com.amazon.corretto.crypto.provider.test.TestUtil.sneakyGetField;
import static com.amazon.corretto.crypto.provider.test.TestUtil.sneakyInvokeExplicit;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KeyAgreement;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;

/** This class contains non-parameterized tests to cover specific cases. */
@ExtendWith(TestResultLogger.class)
@Execution(ExecutionMode.CONCURRENT)
@ResourceLock(value = TestUtil.RESOURCE_GLOBAL, mode = ResourceAccessMode.READ)
public class EvpKeyAgreementSpecificTest {
  private static final Class<?> SPI_CLASS;
  private static final KeyPair EC_KEYPAIR;

  static {
    try {
      SPI_CLASS = Class.forName("com.amazon.corretto.crypto.provider.EvpKeyAgreement");

      // Force loading of native library
      KeyAgreement.getInstance("ECDH", NATIVE_PROVIDER);

      KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
      gen.initialize(new ECGenParameterSpec("NIST P-256"));
      EC_KEYPAIR = gen.generateKeyPair();
    } catch (final Exception ex) {
      throw new AssertionError(ex);
    }
  }

  @Test
  public void wrongKeyTypes() throws Exception {
    final KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
    gen.initialize(2048);
    final KeyPair rsaPair = gen.generateKeyPair();
    assertThrows(
        InvalidKeyException.class, () -> agree(EC_KEYPAIR.getPrivate(), rsaPair.getPublic()));

    assertThrows(
        InvalidKeyException.class, () -> agree(rsaPair.getPrivate(), EC_KEYPAIR.getPublic()));
  }

  @Test
  public void paramMismatch() {
    assertThrows(
        InvalidKeyException.class,
        () ->
            agree(
                EC_KEYPAIR.getPrivate(),
                EvpKeyAgreementTest.buildKeyOnWrongCurve((ECPublicKey) EC_KEYPAIR.getPublic())));
  }

  @Test
  public void testXECKeyAgreementWithBouncyCastle() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    assertAccpXECKeysInteropWith("X25519", TestUtil.BC_PROVIDER);
    assertAccpXECKeysInteropWith("XDH", TestUtil.BC_PROVIDER);
  }

  @Test
  public void testXECKeyAgreementWithSunEC() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    assertAccpXECKeysInteropWith("X25519", Security.getProvider("SunEC"));
    assertAccpXECKeysInteropWith("XDH", Security.getProvider("SunEC"));
  }

  private static void assertAccpXECKeysInteropWith(final String algorithm, final Provider provider)
      throws Exception {
    final KeyPairGenerator keyPairGenerator =
        KeyPairGenerator.getInstance(algorithm, NATIVE_PROVIDER);
    // Exercise the BC TLS compatibility path: callers may invoke initialize(int, SecureRandom)
    // before generateKeyPair(). 255 is the X25519 key size in bits.
    keyPairGenerator.initialize(255, new SecureRandom());
    final KeyPair aliceKeyPair = keyPairGenerator.generateKeyPair();
    final KeyPair bobKeyPair = keyPairGenerator.generateKeyPair();

    final KeyAgreement aliceAgreement = KeyAgreement.getInstance(algorithm, provider);
    aliceAgreement.init(aliceKeyPair.getPrivate());
    aliceAgreement.doPhase(bobKeyPair.getPublic(), true);
    final byte[] aliceSecret = aliceAgreement.generateSecret();

    final KeyAgreement bobAgreement = KeyAgreement.getInstance(algorithm, provider);
    bobAgreement.init(bobKeyPair.getPrivate());
    bobAgreement.doPhase(aliceKeyPair.getPublic(), true);
    final byte[] bobSecret = bobAgreement.generateSecret();

    assertArrayEquals(aliceSecret, bobSecret);
  }

  @Test
  public void testAccpXdhKeyAgreementAcceptsBouncyCastleX25519Key() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    final KeyPair bcKeyPair =
        KeyPairGenerator.getInstance("X25519", TestUtil.BC_PROVIDER).generateKeyPair();
    assertEquals(
        "X25519",
        bcKeyPair.getPublic().getAlgorithm(),
        "BouncyCastle names an X25519 key by its curve, which is the case under test");

    final KeyPair accpKeyPair =
        KeyPairGenerator.getInstance("X25519", NATIVE_PROVIDER).generateKeyPair();

    final KeyAgreement accpAgreement = KeyAgreement.getInstance("XDH", NATIVE_PROVIDER);
    accpAgreement.init(accpKeyPair.getPrivate());
    accpAgreement.doPhase(bcKeyPair.getPublic(), true);

    final KeyAgreement bcAgreement = KeyAgreement.getInstance("X25519", TestUtil.BC_PROVIDER);
    bcAgreement.init(bcKeyPair.getPrivate());
    bcAgreement.doPhase(accpKeyPair.getPublic(), true);

    assertArrayEquals(
        accpAgreement.generateSecret(),
        bcAgreement.generateSecret(),
        "BouncyCastle and ACCP must agree on the shared secret");
  }

  // ACCP registers KeyAgreement under the "XDH" name, whose SupportedKeyClasses (XECPublicKey /
  // XECPrivateKey) also match X448 keys. ACCP only supports X25519, so init'ing with a (SunEC) X448
  // key must fail with InvalidKeyException, letting the JCA fall through to another provider. This
  // is the KeyAgreement-side twin of
  // KeyPairGeneratorTest.initializeWithUnsupportedNamedParameterSpecThrows.
  @Test
  public void xdhKeyAgreementRejectsX448Key() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    final KeyPair x448KeyPair = KeyPairGenerator.getInstance("X448").generateKeyPair();
    final KeyAgreement accpAgreement = KeyAgreement.getInstance("XDH", NATIVE_PROVIDER);
    assertThrows(InvalidKeyException.class, () -> accpAgreement.init(x448KeyPair.getPrivate()));
  }

  // An X25519 public key with a zero u-coordinate has small order, so the agreed secret is all
  // zeros and AWS-LC refuses it with EVP_R_INVALID_PEER_KEY. SunEC rejects the same key with
  // InvalidKeyException ("Point has small order"). The JDK's javax/crypto/KEM/KemTest.java reaches
  // this key through DHKEM by decapsulating an all-zero encapsulation.
  @Test
  public void xdhKeyAgreementRejectsSmallOrderPeerKey() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    final PublicKey smallOrderKey = x25519SmallOrderKey();

    final KeyPair accpKeyPair =
        KeyPairGenerator.getInstance("X25519", NATIVE_PROVIDER).generateKeyPair();
    final KeyAgreement accpAgreement = KeyAgreement.getInstance("XDH", NATIVE_PROVIDER);
    accpAgreement.init(accpKeyPair.getPrivate());

    assertThrows(InvalidKeyException.class, () -> accpAgreement.doPhase(smallOrderKey, true));
  }

  // SubjectPublicKeyInfo for X25519 (OID 1.3.101.110) with a 32-byte all-zero u-coordinate.
  private static PublicKey x25519SmallOrderKey() throws Exception {
    final byte[] zeroUSpki =
        TestUtil.decodeHex(
            "302a300506032b656e032100"
                + "0000000000000000000000000000000000000000000000000000000000000000");
    return KeyFactory.getInstance("XDH", NATIVE_PROVIDER)
        .generatePublic(new X509EncodedKeySpec(zeroUSpki));
  }

  // DIFFERENCES.md documents reusing one initialized KeyAgreement across peers, so a phase that
  // throws must leave the agreement incomplete rather than holding the previous peer's secret.
  @Test
  public void xdhKeyAgreementDiscardsSecretWhenPeerKeyRejected() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    final KeyPairGenerator gen = KeyPairGenerator.getInstance("X25519", NATIVE_PROVIDER);
    final KeyPair ourKeyPair = gen.generateKeyPair();
    final KeyPair peerKeyPair = gen.generateKeyPair();
    final PublicKey smallOrderKey = x25519SmallOrderKey();

    final KeyAgreement accpAgreement = KeyAgreement.getInstance("XDH", NATIVE_PROVIDER);
    accpAgreement.init(ourKeyPair.getPrivate());
    accpAgreement.doPhase(peerKeyPair.getPublic(), true);

    assertThrows(InvalidKeyException.class, () -> accpAgreement.doPhase(smallOrderKey, true));
    assertThrows(
        IllegalStateException.class,
        "KeyAgreement has not been completed",
        () -> accpAgreement.generateSecret());
  }

  // The same guarantee for a peer key that fails before the native agreement runs.
  @Test
  public void xdhKeyAgreementDiscardsSecretWhenPeerKeyWrongType() throws Exception {
    TestUtil.assumeMinimumJavaVersion(17);
    final KeyPairGenerator gen = KeyPairGenerator.getInstance("X25519", NATIVE_PROVIDER);
    final KeyPair ourKeyPair = gen.generateKeyPair();
    final KeyPair peerKeyPair = gen.generateKeyPair();

    final KeyAgreement accpAgreement = KeyAgreement.getInstance("XDH", NATIVE_PROVIDER);
    accpAgreement.init(ourKeyPair.getPrivate());
    accpAgreement.doPhase(peerKeyPair.getPublic(), true);

    assertThrows(
        InvalidKeyException.class, () -> accpAgreement.doPhase(EC_KEYPAIR.getPublic(), true));
    assertThrows(
        IllegalStateException.class,
        "KeyAgreement has not been completed",
        () -> accpAgreement.generateSecret());
  }

  @Test
  public void evilEcKeys() {
    final Key privKey = EC_KEYPAIR.getPrivate();
    assertThrows(
        InvalidKeyException.class,
        () ->
            agree(
                privKey,
                EvpKeyAgreementTest.buildKeyAtInfinity((ECPublicKey) EC_KEYPAIR.getPublic())));

    assertThrows(
        InvalidKeyException.class,
        () ->
            agree(
                privKey,
                EvpKeyAgreementTest.buildKeyOffCurve((ECPublicKey) EC_KEYPAIR.getPublic())));
  }

  private static void assertKeyEquals(String message, Key a, Key b) {
    assertEquals(a.getFormat(), b.getFormat(), message);
    assertArrayEquals(a.getEncoded(), b.getEncoded(), message);
  }

  private static byte[] agree(Key privateKeyRaw, Key publicKeyRaw) throws Throwable {
    KeyFactory kf = KeyFactory.getInstance("EC", NATIVE_PROVIDER);

    Key privateKey = kf.translateKey(privateKeyRaw);
    Key publicKey = kf.translateKey(publicKeyRaw);

    // Horribly evil!
    synchronized (privateKey) {
      synchronized (publicKey) {
        long privatePtr =
            (long)
                sneakyGetField(
                    sneakyGetField(sneakyGetField(privateKey, "internalKey"), "cell"), "ptr");
        long publicPtr =
            (long)
                sneakyGetField(
                    sneakyGetField(sneakyGetField(publicKey, "internalKey"), "cell"), "ptr");
        return sneakyInvokeExplicit(SPI_CLASS, "agree", null, privatePtr, publicPtr);
      }
    }
  }
}
