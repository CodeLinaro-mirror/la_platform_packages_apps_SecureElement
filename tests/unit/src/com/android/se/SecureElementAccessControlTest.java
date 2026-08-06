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

import static com.android.internal.telephony.uicc.UiccConstants.AID_ARAD_BYTES;
import static com.android.internal.telephony.uicc.UiccConstants.AID_ARAM_BYTES;
import static com.android.internal.telephony.uicc.UiccConstants.AID_DEFAULT_BYTES;
import static com.android.internal.telephony.uicc.UiccConstants.AID_ISDR_BYTES;
import static com.android.internal.telephony.uicc.UiccConstants.AID_ISD_BYTES;
import static com.android.internal.telephony.uicc.UiccConstants.AID_PKCS15_BYTES;

import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyByte;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import android.content.ContextWrapper;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.hardware.secure_element.ISecureElement;
import android.se.omapi.ISecureElementListener;
import android.test.mock.MockPackageManager;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.se.security.AccessControlEnforcer;
import com.android.se.security.ChannelAccess;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.lang.reflect.Field;
import java.security.AccessControlException;
import java.util.ArrayList;
import java.util.List;

@RunWith(AndroidJUnit4.class)
public final class SecureElementAccessControlTest {

    private static final byte[] RANDOM_AID = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05};
    private static final String TEST_PACKAGE_NAME = "com.example.carrier";

    private Terminal mTerminal;
    private ISecureElementListener mMockListener;

    private static final class TestContext extends ContextWrapper {
        private final PackageManager mPm;
        TestContext(PackageManager pm) {
            super(InstrumentationRegistry.getInstrumentation().getTargetContext());
            mPm = pm;
        }
        @Override
        public PackageManager getPackageManager() {
            return mPm;
        }
    }

    private static final class TestPackageManager extends MockPackageManager {
        @Override
        public PackageInfo getPackageInfo(String packageName, int flags) {
            PackageInfo info = new PackageInfo();
            info.packageName = packageName;
            return info;
        }
        @Override
        public int checkPermission(String permName, String pkgName) {
            return PackageManager.PERMISSION_DENIED;
        }
    }

    private static final class TestAccessControlEnforcer extends AccessControlEnforcer {
        TestAccessControlEnforcer(Terminal terminal) {
            super(terminal);
        }
        @Override
        public synchronized void initialize() {
        }
        @Override
        public boolean isNoRuleFound() {
            return false;
        }
        @Override
        public synchronized boolean checkCarrierPrivilege(PackageInfo pkgInfo,
                List<byte[]> hashes, boolean checkRefresh) {
            return true;
        }
        @Override
        public List<byte[]> getAppCertHashes(String packageName) {
            List<byte[]> list = new ArrayList<byte[]>();
            list.add(new byte[] { 0x01, 0x02, 0x03 });
            return list;
        }
        @Override
        public ChannelAccess getAccessRule(byte[] aid, List<byte[]> hashes) {
            throw new AccessControlException("Blocked by test enforcer");
        }
        @Override
        public ChannelAccess setUpChannelAccess(byte[] aid, List<byte[]> hashes,
                String packageName, boolean checkRefresh) {
            throw new AccessControlException("Blocked by test enforcer");
        }
    }

    @Before
    public void setUp() throws Exception {
        TestPackageManager testPm = new TestPackageManager();
        TestContext testContext = new TestContext(testPm);

        mTerminal = new Terminal(SecureElementService.UICC_TERMINAL + "1", testContext);
        mMockListener = mock(ISecureElementListener.class);

        Field isConnectedField = Terminal.class.getDeclaredField("mIsConnected");
        isConnectedField.setAccessible(true);
        isConnectedField.set(mTerminal, true);

        ISecureElement mockHal = mock(ISecureElement.class);
        when(mockHal.openLogicalChannel(any(), anyByte()))
                .thenThrow(new RuntimeException("HAL failure in test"));
        when(mockHal.openBasicChannel(any(), anyByte()))
                .thenThrow(new RuntimeException("HAL failure in test"));
        Field halField = Terminal.class.getDeclaredField("mAidlHal");
        halField.setAccessible(true);
        halField.set(mTerminal, mockHal);

        TestAccessControlEnforcer testEnforcer = new TestAccessControlEnforcer(mTerminal);
        testEnforcer.setPackageManager(testPm);
        mTerminal.setAccessControlEnforcerForTest(testEnforcer);
    }

    @Test
    public void testRandomAid_CarrierPrivilegeCaller_BypassesEnforcer() {
        assertThrows(
                RuntimeException.class,
                () ->
                        mTerminal.openLogicalChannel(
                                null,
                                RANDOM_AID,
                                (byte) 0x00,
                                mMockListener,
                                TEST_PACKAGE_NAME,
                                null,
                                0));
    }

    private void assertRestrictedAidBlockedByEnforcer(byte[] aid) {
        assertThrows(
                SecurityException.class,
                () ->
                        mTerminal.openLogicalChannel(
                                null, aid, (byte) 0x00, mMockListener, TEST_PACKAGE_NAME, null, 0));
    }

    @Test
    public void testIsdrAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer() {
        assertRestrictedAidBlockedByEnforcer(AID_ISDR_BYTES);
    }

    @Test
    public void testAramAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer() {
        assertRestrictedAidBlockedByEnforcer(AID_ARAM_BYTES);
    }

    @Test
    public void testAradAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer() {
        assertRestrictedAidBlockedByEnforcer(AID_ARAD_BYTES);
    }

    @Test
    public void testIsdAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer() {
        assertRestrictedAidBlockedByEnforcer(AID_ISD_BYTES);
    }

    @Test
    public void testRandomAid_CarrierPrivilegeCaller_BypassesEnforcer_BasicChannel()
            throws Exception {
        org.junit.Assert.assertNull(
                mTerminal.openBasicChannel(
                        null,
                        RANDOM_AID,
                        (byte) 0x00,
                        mMockListener,
                        TEST_PACKAGE_NAME,
                        null,
                        0));
    }

    private void assertRestrictedAidBlockedByEnforcerOnBasicChannel(byte[] aid)
            throws Exception {
        org.junit.Assert.assertNull(
                mTerminal.openBasicChannel(
                        null, aid, (byte) 0x00, mMockListener, TEST_PACKAGE_NAME, null, 0));
    }

    @Test
    public void testIsdrAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(AID_ISDR_BYTES);
    }

    @Test
    public void testAramAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(AID_ARAM_BYTES);
    }

    @Test
    public void testAradAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(AID_ARAD_BYTES);
    }

    @Test
    public void testIsdAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(AID_ISD_BYTES);
    }

    @Test
    public void testDefaultAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer()
            throws Exception {
        org.junit.Assert.assertNull(
                mTerminal.openLogicalChannel(
                        null,
                        AID_DEFAULT_BYTES,
                        (byte) 0x00,
                        mMockListener,
                        TEST_PACKAGE_NAME,
                        null,
                        0));
    }

    @Test
    public void
            testDefaultAid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(AID_DEFAULT_BYTES);
    }

    @Test
    public void testPkcs15Aid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer() {
        assertRestrictedAidBlockedByEnforcer(AID_PKCS15_BYTES);
    }

    @Test
    public void
            testPkcs15Aid_CarrierPrivilegeCaller_ExcludesBypass_BlockedByEnforcer_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(AID_PKCS15_BYTES);
    }

    @Test
    public void testIsdrPrefixAid_CarrierPrivilege_Blocked() {
        assertRestrictedAidBlockedByEnforcer(
                new byte[] {(byte) 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10});
    }

    @Test
    public void testIsdrPrefixAid_CarrierPrivilege_Blocked_BasicChannel()
            throws Exception {
        assertRestrictedAidBlockedByEnforcerOnBasicChannel(
                new byte[] {(byte) 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10});
    }
}
