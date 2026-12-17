/*
 * Licensed to Systerel under one or more contributor license
 * agreements. See the NOTICE file distributed with this work
 * for additional information regarding copyright ownership.
 * Systerel licenses this file to you under the Apache
 * License, Version 2.0 (the "License"); you may not use this
 * file except in compliance with the License. You may obtain
 * a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

/** \file
 *
 * \brief Client secure channel token lifetime bounded by #SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME
 *        (SecurityPolicy None, sockets and services stubbed).
 *
 * Checks that the client requests the maximum instead of a greater configured lifetime,
 * and that it renews the token after 75% of the RevisedLifetime bounded to the maximum,
 * even if the server revises a greater lifetime than the requested one.
 *
 * tests/ClientServer/CMakeLists.txt defines SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME=3000 for this target only,
 * so that the renew delay bounded by the maximum is observable.
 *
 * If you want to debug the exe, you should define env var CK_FORK=no
 */

#include <check.h>
#include <stdlib.h> /* EXIT_* */
#include <string.h>

#include "check_sc_rcv_helpers.h"
#include "event_helpers.h"
#include "sopc_common.h"
#include "sopc_crypto_profiles.h"
#include "sopc_mem_alloc.h"
#include "sopc_secure_channels_api.h"
#include "sopc_time_reference.h"
#include "sopc_toolkit_config.h"
#include "sopc_user_app_itf.h"
#include "stub_sc_sopc_sockets_api.h"

#if SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME != 3000
#error "The tests expect SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME=3000 defined by tests/ClientServer/CMakeLists.txt"
#endif

/* SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME as a UInt32 in little endian */
#define MAX_LIFETIME_HEX "b80b0000"
/* Configured requested lifetime below the maximum (1600 ms <=> 0x640) */
#define LIFETIME_BELOW_MAX_MS 1600
#define LIFETIME_BELOW_MAX_HEX "40060000"
/* RevisedLifetime above LIFETIME_BELOW_MAX_MS and below the maximum (2000 ms <=> 0x7d0) */
#define REVISED_LIFETIME_BELOW_MAX_MS 2000
#define REVISED_LIFETIME_BELOW_MAX_HEX "d0070000"
/* Configured requested lifetime and RevisedLifetime above the maximum (100000 ms <=> 0x186a0) */
#define LIFETIME_ABOVE_MAX_MS 100000
#define LIFETIME_ABOVE_MAX_HEX "a0860100"
/* Measurement margin below the expected renew delay (75% of the requested lifetime) */
#define RENEW_DELAY_MARGIN_MS 100
/* Additional wait for the renew request after the upper bound of its delay, so that a late request fails the
 * delay check instead of the wait timeout */
#define RENEW_WAIT_MARGIN_MS 1000
/* libcheck timeout of a test (default 4 s): connection, then wait for the renew request */
#define TEST_CASE_TIMEOUT_S 10

/* Security header with SecurityPolicy None, after the SC id */
#define OPN_SECU_HEADER_POLICY_NONE                                                                            \
    "2f000000687474703a2f2f6f7063666f756e646174696f6e2e6f72672f55412f5365637572697479506f6c696379234e6f6e65ff" \
    "ffffffffffffff"
/* SC id = 833084066 <=> 0xa2daa731, set by the server in the Issue response */
#define OPN_SC_ID "a2daa731"

/* OPN request sent by the client: SC id, SeqNum and RequestId, RequestType and RequestedLifetime as parameters.
 * The timestamp of the request header (OPN_REQ_TIMESTAMP_START, OPN_REQ_TIMESTAMP_LENGTH) is set to 0. */
#define OPN_REQ(scIdHex, seqNumHex, requestTypeHex, requestedLifetimeHex)                       \
    "4f504e4684000000" scIdHex OPN_SECU_HEADER_POLICY_NONE seqNumHex seqNumHex                  \
    "0100be01000000000000000000000100000000000000ffffffff0000000000000000000000" requestTypeHex \
    "01000000ffffffff" requestedLifetimeHex
#define OPN_REQ_TIMESTAMP_START 85
#define OPN_REQ_TIMESTAMP_LENGTH 8
#define OPN_REQ_ISSUE(requestedLifetimeHex) OPN_REQ("00000000", "01000000", "00000000", requestedLifetimeHex)
#define OPN_REQ_RENEW(requestedLifetimeHex) OPN_REQ(OPN_SC_ID, "02000000", "01000000", requestedLifetimeHex)

/* OPN Issue response received by the client (SeqNum and RequestId 1, token id 0x3fc1046a, null ServerNonce),
 * with the RevisedLifetime as parameter */
#define OPN_RESP_ISSUE(revisedLifetimeHex)                                                       \
    "4f504e4687000000" OPN_SC_ID OPN_SECU_HEADER_POLICY_NONE                                     \
    "01000000010000000100c1018ea1ed5700bad3010100000000000000000000000000000000000000" OPN_SC_ID \
    "3fc1046a"                                                                                   \
    "8ba1ed5700bad301" revisedLifetimeHex "ffffffff"

static const char* sEndpointUrl = "opc.tcp://localhost:8888/myEndPoint";

static SOPC_SecureChannel_Config scConfig;
static SOPC_Client_Config clientConfig;

/* Configuration SC idx, also used as socket idx and SC connection idx (only 1 SC) */
static uint32_t scConfigIdx = 0;

static void clearToolkit(void)
{
    SOPC_Toolkit_Clear();
    Check_SC_Clear();
}

/**
 * \brief Initializes the toolkit and connects a client SC with SecurityPolicy None until the OPN Issue request.
 *
 * \param requestedLifetime  Requested lifetime of the SC configuration in milliseconds
 * \param expOpnReqHex       Expected OPN Issue request (hexadecimal, timestamp set to 0)
 */
static void startSC(uint32_t requestedLifetime, const char* expOpnReqHex)
{
    SOPC_Log_Configuration logConfiguration = SOPC_Common_GetDefaultLogConfiguration();
    logConfiguration.logSysConfig.fileSystemLogConfig.logDirPath = "./check_sc_client_token_lifetime_logs/";
    logConfiguration.logLevel = SOPC_LOG_LEVEL_DEBUG;
    SOPC_ReturnStatus status = SOPC_Common_Initialize(&logConfiguration, NULL);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    status = SOPC_Toolkit_Initialize(NULL);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    Check_SC_Init();

    memset(&scConfig, 0, sizeof(SOPC_SecureChannel_Config));
    SOPC_ClientConfig_Initialize(&clientConfig);
    scConfig.isClientSc = true;
    scConfig.clientConfigPtr = &clientConfig;
    scConfig.msgSecurityMode = OpcUa_MessageSecurityMode_None;
    scConfig.reqSecuPolicyUri = SOPC_SecurityPolicy_None_URI;
    scConfig.requestedLifetime = requestedLifetime;
    scConfig.url = sEndpointUrl;
    scConfigIdx = SOPC_ToolkitClient_AddSecureChannelConfig(&scConfig);
    ck_assert_uint_ne(0, scConfigIdx);

    SOPC_SecureChannels_EnqueueEvent(SC_CONNECT, scConfigIdx, (uintptr_t) NULL, 0);
    SOPC_LooperEvent* event = Check_Socket_Event_Received(SOCKET_CREATE_CONNECTION, scConfigIdx, 0);
    ck_assert_ptr_nonnull(event);
    SOPC_Free((void*) event->params);
    SOPC_Free(event);

    SOPC_EventHandler_Post(socketsEventHandler, SOCKET_CREATED, scConfigIdx, (uintptr_t) NULL, scConfigIdx);
    SOPC_EventHandler_Post(socketsEventHandler, SOCKET_CONNECTION, scConfigIdx, (uintptr_t) NULL, scConfigIdx);
    // HEL message, then ACK message: [ACK|F|28|0|65535|65535|67174395|05]
    status = Check_Expected_Sent_Message(scConfigIdx,
                                         "48454c464300000000000000ffff0000ffff0000fbff040005000000230000006f70632e74637"
                                         "03a2f2f6c6f63616c686f73743a383838382f6d79456e64506f696e74",
                                         false, 0, 0);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    status = Simulate_Received_Message(scConfigIdx, "41434b461c00000000000000ffff0000ffff0000fbff040005000000");
    ck_assert_int_eq(SOPC_STATUS_OK, status);

    status =
        Check_Expected_Sent_Message(scConfigIdx, expOpnReqHex, true, OPN_REQ_TIMESTAMP_START, OPN_REQ_TIMESTAMP_LENGTH);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
}

/**
 * \brief Simulates the OPN Issue response, then checks the OPN Renew request and its delay after the response.
 *
 * \param opnRespHex       OPN Issue response (hexadecimal)
 * \param expOpnReqHex     Expected OPN Renew request (hexadecimal, timestamp set to 0)
 * \param minRenewDelayMs  Minimum delay of the Renew request in milliseconds
 * \param maxRenewDelayMs  Delay in milliseconds before which the client shall send the Renew request
 */
static void establishSCAndCheckRenew(char* opnRespHex,
                                     const char* expOpnReqHex,
                                     uint64_t minRenewDelayMs,
                                     uint64_t maxRenewDelayMs)
{
    const SOPC_TimeReference issueTime = SOPC_TimeReference_GetCurrent();
    SOPC_ReturnStatus status = Simulate_Received_Message(scConfigIdx, opnRespHex);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    SOPC_LooperEvent* event = Check_Service_Event_Received(SC_CONNECTED, scConfigIdx, scConfigIdx);
    ck_assert_ptr_nonnull(event);
    SOPC_Free(event);
    event = NULL;

    // Wait longer than Check_Expected_Sent_Message, whose timeout is lower than the renew delay
    WaitEventTimeout(socketsInputEvents, (void**) &event, (uint32_t) maxRenewDelayMs + RENEW_WAIT_MARGIN_MS);
    const SOPC_TimeReference renewDelay = SOPC_TimeReference_GetCurrent() - issueTime;
    ck_assert(CheckEvent("Sockets", event, (int32_t) SOCKET_WRITE, scConfigIdx, 0));
    SOPC_Buffer* buffer = (SOPC_Buffer*) event->params;
    ck_assert_ptr_nonnull(buffer);
    status =
        check_expected_message_helper(expOpnReqHex, buffer, true, OPN_REQ_TIMESTAMP_START, OPN_REQ_TIMESTAMP_LENGTH);
    SOPC_Buffer_Delete(buffer);
    SOPC_Free(event);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    ck_assert_uint_ge(renewDelay, minRenewDelayMs);
    ck_assert_uint_lt(renewDelay, maxRenewDelayMs);
}

/* The client requests the maximum instead of a greater configured lifetime,
 * then renews the token after 75% of the maximum although the server revises a greater lifetime. */
START_TEST(test_requested_lifetime_above_max)
{
    startSC(LIFETIME_ABOVE_MAX_MS, OPN_REQ_ISSUE(MAX_LIFETIME_HEX));
    establishSCAndCheckRenew(OPN_RESP_ISSUE(LIFETIME_ABOVE_MAX_HEX), OPN_REQ_RENEW(MAX_LIFETIME_HEX),
                             SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME * 3 / 4 - RENEW_DELAY_MARGIN_MS,
                             SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME);
}
END_TEST

/* The server revises a greater lifetime than the requested one, below the maximum:
 * the client renews the token after 75% of the RevisedLifetime, not of its requested lifetime. */
START_TEST(test_revised_lifetime_above_requested)
{
    startSC(LIFETIME_BELOW_MAX_MS, OPN_REQ_ISSUE(LIFETIME_BELOW_MAX_HEX));
    establishSCAndCheckRenew(OPN_RESP_ISSUE(REVISED_LIFETIME_BELOW_MAX_HEX), OPN_REQ_RENEW(LIFETIME_BELOW_MAX_HEX),
                             REVISED_LIFETIME_BELOW_MAX_MS * 3 / 4 - RENEW_DELAY_MARGIN_MS,
                             REVISED_LIFETIME_BELOW_MAX_MS);
}
END_TEST

static Suite* tests_make_suite_client_token_lifetime(void)
{
    Suite* s = suite_create("SC layer: client token lifetime bounded by the maximum");
    TCase* tc = tcase_create("Requested lifetime and renew delay");
    tcase_add_checked_fixture(tc, NULL, clearToolkit);
    tcase_set_timeout(tc, TEST_CASE_TIMEOUT_S);
    tcase_add_test(tc, test_requested_lifetime_above_max);
    tcase_add_test(tc, test_revised_lifetime_above_requested);
    suite_add_tcase(s, tc);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(tests_make_suite_client_token_lifetime());
    srunner_run_all(sr, CK_NORMAL);
    int numberFailed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (0 == numberFailed) ? EXIT_SUCCESS : EXIT_FAILURE;
}
