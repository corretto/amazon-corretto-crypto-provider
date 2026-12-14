// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package com.amazon.corretto.crypto.provider.test;

import static com.amazon.corretto.crypto.provider.test.TestUtil.sneakyInvoke;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;

/**
 * Tests for the temporary directory handling in {@code Loader}. These tests mutate global system
 * properties, so they must not run concurrently with other tests.
 */
@ExtendWith(TestResultLogger.class)
@Execution(ExecutionMode.SAME_THREAD)
@ResourceLock(value = TestUtil.RESOURCE_GLOBAL, mode = ResourceAccessMode.READ_WRITE)
public class LoaderTest {
  private static final String TMP_DIR_PROPERTY = "com.amazon.corretto.crypto.provider.tmpdir";
  private static final String TEST_PREFIX = "accp-loader-test-";

  private static Class<?> loaderClass;

  @BeforeAll
  public static void setup() throws Exception {
    loaderClass = Class.forName("com.amazon.corretto.crypto.provider.Loader");
  }

  private static boolean isPosix() {
    return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
  }

  private static Path createPrivateTmpDir() throws Throwable {
    return sneakyInvoke(loaderClass, "createPrivateTmpDir", TEST_PREFIX);
  }

  private static void assertPrivateDir(final Path dir) throws IOException {
    assertTrue(Files.isDirectory(dir), "Expected directory to exist: " + dir);
    assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)));
  }

  private static void deleteRecursively(final Path path) throws IOException {
    if (!Files.exists(path)) {
      return;
    }
    try (Stream<Path> walk = Files.walk(path)) {
      walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
    }
  }

  private static void restoreProperty(final String name, final String value) {
    if (value == null) {
      System.clearProperty(name);
    } else {
      System.setProperty(name, value);
    }
  }

  /**
   * When the process UID has no passwd entry (e.g. arbitrary-UID containers, Bazel RBE workers),
   * the JDK sets {@code user.name} to {@code "?"}. Creating the private temp directory must not
   * depend on resolving that name to a principal.
   */
  @Test
  public void createPrivateTmpDirWithUnresolvableUserName() throws Throwable {
    assumeTrue(isPosix(), "Requires POSIX file attributes");
    final String originalUserName = System.getProperty("user.name");
    for (final String userName : new String[] {"?", "accp-no-such-user-for-loader-test"}) {
      Path dir = null;
      try {
        System.setProperty("user.name", userName);
        dir = createPrivateTmpDir();
        assertPrivateDir(dir);
      } finally {
        restoreProperty("user.name", originalUserName);
        if (dir != null) {
          deleteRecursively(dir);
        }
      }
    }
  }

  @Test
  public void createPrivateTmpDirCreatesUniqueDirectories() throws Throwable {
    assumeTrue(isPosix(), "Requires POSIX file attributes");
    final Path first = createPrivateTmpDir();
    final Path second = createPrivateTmpDir();
    try {
      assertPrivateDir(first);
      assertPrivateDir(second);
      assertTrue(!first.equals(second), "Expected distinct directories");
    } finally {
      deleteRecursively(first);
      deleteRecursively(second);
    }
  }

  /** A configured tmpdir that does not exist yet must still be created. */
  @Test
  public void createPrivateTmpDirCreatesMissingParent() throws Throwable {
    assumeTrue(isPosix(), "Requires POSIX file attributes");
    final String originalTmpDir = System.getProperty(TMP_DIR_PROPERTY);
    final Path base = Files.createTempDirectory("accp-loader-test-base-");
    final Path missingParent = base.resolve("does").resolve("not").resolve("exist");
    try {
      System.setProperty(TMP_DIR_PROPERTY, missingParent.toString());
      final Path dir = createPrivateTmpDir();
      assertPrivateDir(dir);
      assertEquals(missingParent, dir.getParent());
    } finally {
      restoreProperty(TMP_DIR_PROPERTY, originalTmpDir);
      deleteRecursively(base);
    }
  }
}
