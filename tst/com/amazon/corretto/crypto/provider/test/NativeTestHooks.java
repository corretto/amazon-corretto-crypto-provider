// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package com.amazon.corretto.crypto.provider.test;

import com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider;
import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtensionContext;

/** Hooks for {@link NativeTest} */
public class NativeTestHooks {
  // Note: Since we're not sealing this package by including it in the JAR, any native functions in
  // here need to be
  // generally safe to call.

  public static native void throwException();

  public static native void callAwsLcFipsFailureCallback();

  public static native void resetFipsStatus();

  public static native void getBytes(byte[] array, int offset, int length, int off2, int len2);

  public static native void putBytes(byte[] array, int offset, int length, int off2, int len2);

  public static native void getBytesLocked(
      byte[] array, int offset, int length, int off2, int len2);

  public static native void putBytesLocked(
      byte[] array, int offset, int length, int off2, int len2);

  public static native void borrowCheckRange(
      byte[] array, int offset, int length, int off2, int len2);

  /** Whether ACCP's native suite table, compiled from the linked AWS-LC, lists the suite. */
  public static native boolean hpkeSuiteAvailable(int kemId, int kdfId, int aeadId);

  /**
   * Deterministic KAT seal: message i uses sequence i; encapsulation goes to {@code encOut}. Only
   * builds with ENABLE_NATIVE_TEST_HOOKS define it; check {@link #hasHpkeSeedHook()} first.
   */
  public static native byte[][] hpkeSealWithSeedForTesting(
      int kemId,
      int kdfId,
      int aeadId,
      byte[] recipientPublicKey,
      byte[] info,
      byte[] seed,
      byte[][] aads,
      byte[][] plaintexts,
      byte[] encOut);

  /**
   * Whether this build defines {@link #hpkeSealWithSeedForTesting}. Unlike the other hooks, it is
   * compiled only with ENABLE_NATIVE_TEST_HOOKS, so {@link #hasNativeHooks()} does not imply it.
   */
  public static boolean hasHpkeSeedHook() {
    try {
      // Suite (0, 0, 0) is unknown, so a present hook rejects it before touching any argument.
      hpkeSealWithSeedForTesting(0, 0, 0, null, null, null, null, null, null);
      return true;
    } catch (final UnsatisfiedLinkError expected) {
      return false;
    } catch (final IllegalArgumentException expected) {
      return true;
    }
  }

  public static boolean hasNativeHooks() {
    try {
      // Force loading library
      if (AmazonCorrettoCryptoProvider.INSTANCE.getLoadingError() != null) {
        return false;
      }
      try {
        NativeTestHooks.throwException();
      } catch (final IllegalArgumentException expected) {
        return expected.getMessage().equals("Test exception message");
      }
      return false;
    } catch (final Throwable t) {
      return false;
    }
  }

  public static class RequireHooks implements ExecutionCondition {
    private static final ConditionEvaluationResult ENABLED =
        ConditionEvaluationResult.enabled("Hooks present");
    private static final ConditionEvaluationResult DISABLED =
        ConditionEvaluationResult.disabled("Hooks missing");

    @Override
    public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
      return hasNativeHooks() ? ENABLED : DISABLED;
    }
  }
}
