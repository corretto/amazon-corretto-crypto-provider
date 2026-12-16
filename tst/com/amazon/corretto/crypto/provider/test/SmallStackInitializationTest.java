// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package com.amazon.corretto.crypto.provider.test;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider;
import java.util.concurrent.FutureTask;
import javax.crypto.Cipher;

/**
 * Verifies that ACCP initializes without crashing when the first algorithm request happens on a
 * thread with minimal remaining stack space for the AWS-LC self-test. Starts a thread with a small
 * stack and recurses 200 levels before installing ACCP and requesting an AES/GCM cipher, ensuring
 * the call waits for the self-test to finish on its own thread and returns an ACCP cipher.
 */
public class SmallStackInitializationTest {
  public static void main(String[] args) throws Exception {
    FutureTask<Void> task = new FutureTask<>(() -> recurse(200));
    new Thread(null, task, "small-stack", 256 * 1024).start();
    task.get();
  }

  private static Void recurse(int depth) throws Exception {
    if (depth > 0) {
      return recurse(depth - 1);
    }
    AmazonCorrettoCryptoProvider.install();
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");

    if (AmazonCorrettoCryptoProvider.INSTANCE.getLoadingError() != null) {
      throw new AssertionError(AmazonCorrettoCryptoProvider.INSTANCE.getLoadingError());
    }

    assertEquals(AmazonCorrettoCryptoProvider.class, c.getProvider().getClass());
    return null;
  }
}
