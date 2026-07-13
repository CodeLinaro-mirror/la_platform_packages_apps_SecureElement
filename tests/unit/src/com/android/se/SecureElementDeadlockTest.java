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

import android.util.Log;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyByte;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

import android.content.Context;
import android.content.ContextWrapper;
import android.hardware.secure_element.ISecureElement;
import android.hardware.secure_element.ISecureElementCallback;
import android.os.IBinder;
import android.os.ServiceManager;
import android.se.omapi.ISecureElementChannel;
import android.se.omapi.ISecureElementReader;
import android.se.omapi.ISecureElementSession;
import android.se.omapi.ISecureElementService;
import android.se.omapi.ISecureElementListener;
import com.android.se.security.AccessControlEnforcer;
import com.android.se.security.ChannelAccess;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.lang.reflect.Field;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(AndroidJUnit4.class)
public final class SecureElementDeadlockTest {

    private ISecureElement mMockHal;
    private ISecureElement mOriginalHal;
    private AccessControlEnforcer mOriginalEnforcer;
    private boolean mOriginalIsConnected;
    private Context mOriginalContext;
    private ISecureElementCallback mCapturedCallback;
    private Terminal mTerminal;

    @Before
    public void setUp() throws Exception {
        // Get the local service instance (blocks until registered in ServiceManager)
        IBinder binder = ServiceManager.waitForService(Context.SECURE_ELEMENT_SERVICE);
        Assert.assertNotNull("SecureElementService is not running", binder);

        // Get SecureElementService instance via this$0 field of the Binder stub
        Field serviceField = binder.getClass().getDeclaredField("this$0");
        serviceField.setAccessible(true);
        SecureElementService service = (SecureElementService) serviceField.get(binder);

        // Get mTerminals map from SecureElementService
        Field terminalsField = SecureElementService.class.getDeclaredField("mTerminals");
        terminalsField.setAccessible(true);
        @SuppressWarnings("unchecked")
        LinkedHashMap<String, Terminal> terminals =
                (LinkedHashMap<String, Terminal>) terminalsField.get(service);

        // Target the eSE1 terminal
        mTerminal = terminals.get("eSE1");
        Assert.assertNotNull("eSE1 terminal not found", mTerminal);

        // Drain any pending initialization tasks from the terminal's handler thread
        // before injecting mock objects, to prevent concurrent race conditions.
        drainHandlerQueue();

        // Save original Context and inject a custom TestContext wrapper on the terminal
        // to bypass local enforceCallingOrSelfPermission checks without Mockito class-mocking
        Field contextField = Terminal.class.getDeclaredField("mContext");
        contextField.setAccessible(true);
        mOriginalContext = (Context) contextField.get(mTerminal);
        Context testContext = new TestContext(mOriginalContext);
        contextField.set(mTerminal, testContext);

        // Save original Enforcer and inject a static TestAccessControlEnforcer
        // subclass to bypass Mockito class-mocking restrictions in direct-boot
        // UID contexts. We do this BEFORE mocking the HAL so that any active or pending
        // rule-loading triggers cannot call methods on the mocked HAL before stubbing.
        ChannelAccess allowedAccess = ChannelAccess.getPrivilegeAccess("com.android.se", 0);
        AccessControlEnforcer testEnforcer =
                new TestAccessControlEnforcer(mTerminal, allowedAccess);

        Field enforcerField = Terminal.class.getDeclaredField("mAccessControlEnforcer");
        enforcerField.setAccessible(true);
        mOriginalEnforcer = (AccessControlEnforcer) enforcerField.get(mTerminal);
        enforcerField.set(mTerminal, testEnforcer);

        // Save original connection state
        Field connectedField = Terminal.class.getDeclaredField("mIsConnected");
        connectedField.setAccessible(true);
        mOriginalIsConnected = connectedField.getBoolean(mTerminal);

        // Mock the AIDL HAL interface
        mMockHal = mock(ISecureElement.class);

        // Save original HAL and replace it on the active terminal
        Field halField = Terminal.class.getDeclaredField("mAidlHal");
        halField.setAccessible(true);
        mOriginalHal = (ISecureElement) halField.get(mTerminal);
        halField.set(mTerminal, mMockHal);

        // Also mock asBinder() to return a mock IBinder so linkToDeath won't crash
        IBinder mockBinder = mock(IBinder.class);
        doReturn(mockBinder).when(mMockHal).asBinder();

        // Stub card presence to return true
        doReturn(true).when(mMockHal).isCardPresent();

        // Stub ATR to return a valid dummy ATR
        doReturn(new byte[] { (byte) 0x3B, (byte) 0x00 }).when(mMockHal).getAtr();

        // Get the mAidlCallback field from Terminal using reflection
        Field callbackField = Terminal.class.getDeclaredField("mAidlCallback");
        callbackField.setAccessible(true);
        mCapturedCallback = (ISecureElementCallback) callbackField.get(mTerminal);
    }

    @After
    public void tearDown() throws Exception {
        if (mTerminal != null) {
            // Drain the Terminal handler queue to prevent async runnables from leaking
            // and polluting the state of subsequent test iterations.
            drainHandlerQueue();

            // Restore original HAL
            Field halField = Terminal.class.getDeclaredField("mAidlHal");
            halField.setAccessible(true);
            halField.set(mTerminal, mOriginalHal);

            // Restore original Enforcer
            Field enforcerField =
                    Terminal.class.getDeclaredField("mAccessControlEnforcer");
            enforcerField.setAccessible(true);
            enforcerField.set(mTerminal, mOriginalEnforcer);

            // Restore original connection state
            Field connectedField = Terminal.class.getDeclaredField("mIsConnected");
            connectedField.setAccessible(true);
            connectedField.set(mTerminal, mOriginalIsConnected);

            // Restore original context
            Field contextField = Terminal.class.getDeclaredField("mContext");
            contextField.setAccessible(true);
            contextField.set(mTerminal, mOriginalContext);
        }
    }

    private void drainHandlerQueue() throws Exception {
        Field handlerField = Terminal.class.getDeclaredField("mHandler");
        handlerField.setAccessible(true);
        android.os.Handler handler = (android.os.Handler) handlerField.get(mTerminal);
        if (handler != null) {
            CountDownLatch latch = new CountDownLatch(1);
            handler.post(latch::countDown);
            latch.await(5, TimeUnit.SECONDS);
        }
    }

    @Test(timeout = 15000) // Timeout to catch deadlock
    public void testDeadlockTransmitVsReset() throws Exception {
        // Use AtomicReferences to catch exceptions from background threads
        AtomicReference<Exception> threadAException = new AtomicReference<>();
        AtomicReference<Exception> threadBException = new AtomicReference<>();
        // 1. Stub transmit to block deterministically using a release latch
        CountDownLatch transmitStarted = new CountDownLatch(1);
        CountDownLatch releaseTransmit = new CountDownLatch(1);
        doAnswer(invocation -> {
            Log.i("SecureElementDeadlockTest", "HAL transmit mock called, blocking thread");
            transmitStarted.countDown();
            // Hold the Channel Lock mid-transmit by waiting on the release latch
            try {
                releaseTransmit.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Log.e("SecureElementDeadlockTest", "Transmit mock await interrupted", e);
            }
            Log.i("SecureElementDeadlockTest", "HAL transmit mock unblocked");
            return new byte[] { (byte) 0x90, (byte) 0x00 };
        }).when(mMockHal).transmit(any());
        // 2. Stub reset to trigger onStateChange synchronously
        doAnswer(invocation -> {
            Log.i("SecureElementDeadlockTest", "HAL reset mock called");
            if (mCapturedCallback != null) {
                Log.i(
                        "SecureElementDeadlockTest",
                        "HAL reset mock triggering callback synchronously");
                // Synchronously call state change callback
                mCapturedCallback.onStateChange(true, "reset_simulated");
            } else {
                Log.e(
                        "SecureElementDeadlockTest",
                        "HAL reset mock failed: mCapturedCallback is NULL!");
            }
            return null;
        }).when(mMockHal).reset();
        // Setup service interface access to open a channel
        IBinder binder = ServiceManager.getService(Context.SECURE_ELEMENT_SERVICE);
        ISecureElementService omapiService = ISecureElementService.Stub.asInterface(binder);
        ISecureElementReader reader = omapiService.getReader("eSE1");
        // Force the reader connection state to true so we can open session
        Field connectedField = Terminal.class.getDeclaredField("mIsConnected");
        connectedField.setAccessible(true);
        connectedField.set(mTerminal, true);
        ISecureElementSession session = reader.openSession();
        // Stub openBasicChannel to succeed
        doAnswer(invocation -> {
            return new byte[] { (byte) 0x90, (byte) 0x00 };
        }).when(mMockHal).openBasicChannel(any(), anyByte());
        ISecureElementListener listener = new ISecureElementListener.Stub() {
            @Override
            public int getInterfaceVersion() {
                return super.VERSION;
            }
            @Override
            public String getInterfaceHash() {
                return super.HASH;
            }
        };
        ISecureElementChannel channel =
                session.openBasicChannel(new byte[0], (byte) 0x00, listener);
        Assert.assertNotNull("Failed to open basic channel", channel);
        // Start Thread A: Execute transmit() which will block holding Channel Lock
        Thread threadA = new Thread(() -> {
            try {
                Log.i("SecureElementDeadlockTest", "Thread A started, calling transmit");
                channel.transmit(new byte[] { 0x00, 0x00, 0x00, 0x00 });
                Log.i("SecureElementDeadlockTest", "Thread A transmit returned");
            } catch (Exception e) {
                Log.e("SecureElementDeadlockTest", "Exception in Thread A transmit", e);
                threadAException.set(e);
            }
        });
        // Start Thread B: Trigger reset() which will try to acquire Terminal Lock
        // and then Channel Lock in callback
        Thread threadB = new Thread(() -> {
            try {
                Log.i(
                        "SecureElementDeadlockTest",
                        "Thread B started, waiting for transmit to lock");
                // Wait up to 10 seconds. Check if it actually succeeded.
                boolean reachedTransmit = transmitStarted.await(10, TimeUnit.SECONDS);
                if (!reachedTransmit) {
                    throw new IllegalStateException("Thread A never reached transmit() mock!");
                }
                Log.i("SecureElementDeadlockTest", "Thread B calling reader.reset()");
                reader.reset();
                Log.i("SecureElementDeadlockTest", "Thread B reader.reset() returned");
            } catch (Exception e) {
                Log.e("SecureElementDeadlockTest", "Exception in Thread B reset", e);
                threadBException.set(e);
            }
        });

        threadA.start();
        threadB.start();

        // We only wait for Thread B (reset thread) to finish.
        // Thread A (transmit) is blocked on releaseTransmit.
        // If there is a deadlock, Thread B will hang waiting for the Channel Lock
        // held by Thread A.
        // If there is no deadlock, Thread B's reader.reset() returns immediately
        // because the callback is asynchronous.
        threadB.join(5000); // 5 seconds timeout
        // Release the blocked mock thread to allow Thread A to terminate cleanly
        releaseTransmit.countDown();
        threadA.join(2000);
        // Check if either thread crashed. If they did, fail the test immediately.
        if (threadAException.get() != null) {
            throw new RuntimeException("Thread A crashed", threadAException.get());
        }
        if (threadBException.get() != null) {
            throw new RuntimeException("Thread B crashed", threadBException.get());
        }
        Assert.assertFalse("Thread B (reset) deadlocked and is still alive!", threadB.isAlive());
    }

    private static class TestAccessControlEnforcer extends AccessControlEnforcer {
        private final ChannelAccess mAllowedAccess;

        TestAccessControlEnforcer(Terminal terminal, ChannelAccess allowedAccess) {
            super(terminal);
            mAllowedAccess = allowedAccess;
        }

        @Override
        public synchronized ChannelAccess setUpChannelAccess(
                byte[] aid,
                List<byte[]> appCertHashes,
                String packageName,
                boolean checkRefreshTag) {
            return mAllowedAccess;
        }

        @Override
        public synchronized void initialize() {
            // No-op to bypass rule fetching and prevent concurrent HAL interactions
        }

        @Override
        public boolean isNoRuleFound() {
            return false;
        }
    }

    private static class TestContext extends ContextWrapper {
        TestContext(Context base) {
            super(base);
        }

        @Override
        public void enforceCallingOrSelfPermission(String permission, String message) {
            // Bypass permission check (do nothing)
        }
    }
}
