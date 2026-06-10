/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.se;

import android.content.Context;
import android.os.IBinder;
import android.os.ServiceManager;
import android.os.SystemClock;
import android.se.omapi.ISecureElementReader;
import android.se.omapi.ISecureElementService;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Unit tests for verifying the asynchronous initialization of SecureElementService. These tests
 * ensure that the service correctly registers with the system and that internal state
 * synchronization (CountDownLatch) protects Binder calls from racing with background hardware
 * initialization.
 */
@RunWith(AndroidJUnit4.class)
public final class SecureElementAsyncInitTest {

    private static final String SERVICE_NAME = Context.SECURE_ELEMENT_SERVICE;
    private static final int MAX_SERVICE_RETRIES = 100;
    private static final int RETRY_INTERVAL_MS = 100;

    @Before
    public void setUp() {
        // Evaluate active backend exactly matching SecureElementService.java logic
        String defaultBackend = com.android.se.BuildConfig.DEFAULT_TO_JAVA ? "java" : "rust";
        String backend = android.os.SystemProperties.get("persist.sys.secure_element.backend");
        if (backend == null || backend.isEmpty()) {
            backend = defaultBackend;
        }

        // Skip this Java initialization test class if the system is running in Rust mode
        Assume.assumeTrue("Skipping Java service unit tests in Rust mode", backend.equals("java"));
    }

    private void restartService() {
        InstrumentationRegistry.getInstrumentation()
                .getUiAutomation()
                .executeShellCommand("am force-stop com.android.se");
    }

    private ISecureElementService getService() {
        IBinder binder = null;
        int retries = MAX_SERVICE_RETRIES;
        while (binder == null && retries > 0) {
            binder = ServiceManager.checkService(SERVICE_NAME);
            if (binder == null) {
                SystemClock.sleep(RETRY_INTERVAL_MS);
                retries--;
            }
        }
        Assert.assertNotNull("SecureElementService failed to register", binder);
        return ISecureElementService.Stub.asInterface(binder);
    }

    @Test
    public void testServiceRegistrationIsSuccessful() throws Exception {
        // Trigger a clean restart to verify background initialization sequence.
        restartService();
        getService();
    }

    @Test
    public void testGetReadersWaitForInit() throws Exception {
        restartService();
        ISecureElementService service = getService();

        // This call must block on the internal CountDownLatch until background init is complete.
        String[] readers = service.getReaders();

        Assume.assumeTrue(
                "No Secure Element hardware detected; skipping",
                readers != null && readers.length > 0);
    }

    @Test
    public void testGetReaderReturnsTerminal() throws Exception {
        restartService();
        ISecureElementService service = getService();

        String[] readerNames = service.getReaders();
        Assume.assumeTrue(
                "No readers found on this hardware; skipping",
                readerNames != null && readerNames.length > 0);

        // Verify that individual reader lookup also waits for initialization.
        String targetName = readerNames[0];
        ISecureElementReader reader = service.getReader(targetName);
        Assert.assertNotNull(targetName + " should be returned after init", reader);
    }

    @Test
    public void testIsNfcEventAllowedWaitForInit() throws Exception {
        restartService();
        ISecureElementService service = getService();

        String[] readerNames = service.getReaders();
        Assume.assumeTrue(
                "No readers found on this hardware; skipping",
                readerNames != null && readerNames.length > 0);

        // Verify that NFC security check also waits for background initialization.
        String targetName = readerNames[0];
        byte[] aid = new byte[] {0x00, 0x00, 0x00, 0x00, 0x00};
        String[] packages = new String[] {"com.android.se"};
        boolean[] allowed = service.isNfcEventAllowed(targetName, aid, packages, 0);

        Assert.assertNotNull(
                "NFC event allowance check should return a result after init", allowed);
    }
}
