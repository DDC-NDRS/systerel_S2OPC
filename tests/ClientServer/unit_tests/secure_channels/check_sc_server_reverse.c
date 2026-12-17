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
 * \brief Server reverse connection timeouts in the secure channels layer (sockets and services stubbed).
 *
 * Checks that the server waits for Hello after ReverseHello during
 * #SOPC_REVERSE_CONNECTION_WAIT_HELLO_TIMEOUT_MS instead of #SOPC_SC_CONNECTION_TIMEOUT_MS,
 * that #SOPC_SC_CONNECTION_TIMEOUT_MS applies again from Hello reception,
 * and that a new reverse connection is attempted after expiry.
 * Also checks that the server bounds the token lifetime revised in the OPN responses (Issue and Renew)
 * within [#SOPC_MINIMUM_SECURE_CONNECTION_LIFETIME, #SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME]
 * (the reverse connection only provides the connection).
 *
 * The stub stubs/stub_sc_sopc_sockets_api.c replaces the sockets layer, so no network is used.
 * The tests simulate socket events and record the socket and services events produced by the layer.
 *
 *
 * The target is compiled with short timeouts (see CMakeLists.txt).
 * If you want to debug the exe, you should define env var CK_FORK=no
 */

#include <check.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h> /* EXIT_* */
#include <string.h>

#include "check_sc_rcv_helpers.h"
#include "event_helpers.h"
#include "opcua_statuscodes.h"
#include "sopc_common.h"
#include "sopc_crypto_profiles.h"
#include "sopc_encoder.h"
#include "sopc_helper_encode.h"
#include "sopc_macros.h"
#include "sopc_mem_alloc.h"
#include "sopc_protocol_constants.h"
#include "sopc_secure_channels_api.h"
#include "sopc_threads.h"
#include "sopc_time_reference.h"
#include "sopc_toolkit_config.h"
#include "sopc_toolkit_config_constants.h"
#include "sopc_user_app_itf.h"
#include "stub_sc_sopc_sockets_api.h"

/* Pause of the client after ReverseHello beyond SOPC_SC_CONNECTION_TIMEOUT_MS (test_pause_after_rhe_then_hello) */
#define PAUSE_EXTRA_MS 500
/* Minimum margin of the wait for Hello timeout over SOPC_SC_CONNECTION_TIMEOUT_MS
   to be able to detect different timeouts in this test */
#define WAIT_HELLO_MIN_EXTRA_MS 2000
/* Margin used to cover the delay between start time measurement and actual event treatment */
#define EARLY_MARGIN_MS 500
/* Maximum delay of the expiry event after the expected timeout */
#define EXPIRY_MAX_DELAY_MS 2000
/* Libcheck default (4 s) is lower than the longest scenarios */
#define TEST_CASE_TIMEOUT_S 30

/* Length of the TCP UA message type ("HEL", "ACK", "ERR", "RHE"), followed by the chunk type */
#define MSG_TYPE_LENGTH SOPC_UA_HEADER_ISFINAL_POSITION

/* Endpoint configuration: a single security configuration and a single client to connect */
#define NB_SECU_CONFIGS 1
#define NB_CLIENTS_TO_CONNECT 1

#if SOPC_SC_CONNECTION_TIMEOUT_MS + WAIT_HELLO_MIN_EXTRA_MS > SOPC_REVERSE_CONNECTION_WAIT_HELLO_TIMEOUT_MS
#error "Test requires a wait for Hello timeout >= SOPC_SC_CONNECTION_TIMEOUT_MS + WAIT_HELLO_MIN_EXTRA_MS"
#endif
#if EARLY_MARGIN_MS >= SOPC_SC_CONNECTION_TIMEOUT_MS || EARLY_MARGIN_MS >= WAIT_HELLO_MIN_EXTRA_MS
#error "Test requires EARLY_MARGIN_MS < SOPC_SC_CONNECTION_TIMEOUT_MS and EARLY_MARGIN_MS < WAIT_HELLO_MIN_EXTRA_MS"
#endif

static char sEndpointUrl[] = "opc.tcp://localhost:8888/myEndPoint";
static char sClientUrl[] = "opc.tcp://localhost:4844";
static const char sServerUri[] = "urn:S2OPC:check_sc_server_reverse";

// Socket index simulated by the sockets stub
static const uint32_t socketIdx = 10;

// HEL message with endpoint URL sEndpointUrl
static char sHelloMsg[] =
    "48454c464300000000000000ffff0000ffff0000fbff040005000000230000006f70632e74637"
    "03a2f2f6c6f63616c686f73743a383838382f6d79456e64506f696e74";

/* OPN request with SecurityPolicy None and SecurityMode None, split around its varying fields
 * (SC id, SeqNum and RequestId, RequestType, RequestedLifetime at the end of the message): RequestHandle 1 */
#define OPN_REQ_MSG_HEADER "4f504e4684000000"
#define OPN_REQ_SECU_HEADER                                                                                  \
    "2f000000687474703a2f2f6f7063666f756e646174696f6e2e6f72672f55412f5365637572697479506f6c696379234e6f6e65" \
    "ffffffffffffffff"
#define OPN_REQ_BODY_BEFORE_REQUEST_TYPE "0100be01000000000000000000000100000000000000ffffffff0000000000000000000000"
#define OPN_REQ_BODY_BEFORE_LIFETIME "01000000ffffffff"
#define OPN_REQ_TYPE_ISSUE "00000000"
#define OPN_REQ_TYPE_RENEW "01000000"

/* SC id of the Issue request: the server assigns the SC id in its response */
#define OPN_REQ_NO_SC_ID "00000000"
/* SeqNum and RequestId of the Issue and Renew requests */
#define OPN_REQ_ISSUE_SEQ_NUM "0100000001000000"
#define OPN_REQ_RENEW_SEQ_NUM "0200000002000000"
/* Size of an OPN request in hexadecimal characters, with the final NUL character */
#define OPN_REQ_MSG_SIZE                                                                 \
    sizeof(OPN_REQ_MSG_HEADER OPN_REQ_NO_SC_ID OPN_REQ_SECU_HEADER OPN_REQ_ISSUE_SEQ_NUM \
               OPN_REQ_BODY_BEFORE_REQUEST_TYPE OPN_REQ_TYPE_ISSUE OPN_REQ_BODY_BEFORE_LIFETIME "00000000")

/* Requested lifetimes within the bounds: they differ so that a Renew that returns the Issue lifetime is detected */
#define ISSUE_LIFETIME_MS 60000
#define RENEW_LIFETIME_MS 120000

#if SOPC_MINIMUM_SECURE_CONNECTION_LIFETIME != 1000
#error "requestedLifetimeCases expects the default SOPC_MINIMUM_SECURE_CONNECTION_LIFETIME"
#endif
#if RENEW_LIFETIME_MS >= SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME
#error "Test requires RENEW_LIFETIME_MS < SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME"
#endif

/* RequestedLifetime of the Issue and Renew requests (UInt32 little endian in hexadecimal characters),
 * and RevisedLifetime expected in the responses */
static const struct
{
    const char* issueRequestedHex;
    uint32_t issueRevised;
    const char* renewRequestedHex;
    uint32_t renewRevised;
} requestedLifetimeCases[] = {
    // UINT32_MAX: revised to the maximum
    {"ffffffff", SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME, "ffffffff", SOPC_MAXIMUM_SECURE_CONNECTION_LIFETIME},
    // SOPC_MINIMUM_SECURE_CONNECTION_LIFETIME - 1 = 999 ms: revised to the minimum
    {"e7030000", SOPC_MINIMUM_SECURE_CONNECTION_LIFETIME, "e7030000", SOPC_MINIMUM_SECURE_CONNECTION_LIFETIME},
    // Within the bounds: not modified
    {"60ea0000", ISSUE_LIFETIME_MS, "c0d40100", RENEW_LIFETIME_MS},
};

/* SC id in hexadecimal characters, as the server returns it in the OPN response header */
#define SC_ID_HEX_LENGTH (2 * sizeof(uint32_t))

/* In an OPN response with SecurityMode None, the RevisedLifetime (UInt32) is followed by the null ServerNonce
 * (ByteString length only) at the end of the message */
#define OPN_RESP_REVISED_LIFETIME_FROM_END ((uint32_t)(sizeof(uint32_t) + sizeof(int32_t)))

static SOPC_Server_Config serverConfig;
static SOPC_Endpoint_Config epConfig;
static uint32_t epConfigIdx = 0;

/**
 * \brief Waits for the next socket event requested by the secure channels layer and checks its type.
 *
 * \param expEvent  Expected socket event type
 *
 * \return The socket event, never NULL: the caller frees it and its parameters
 */
static SOPC_LooperEvent* Wait_Socket_Event(const SOPC_Sockets_InputEvent expEvent)
{
    SOPC_LooperEvent* pSocketEvent = NULL;
    WaitEvent(socketsInputEvents, (void**) &pSocketEvent);
    ck_assert_ptr_nonnull(pSocketEvent);
    ck_assert_int_eq((int32_t) expEvent, pSocketEvent->event);
    return pSocketEvent;
}

/**
 * \brief Checks that the secure channels layer requested no socket event.
 */
static void Check_No_Socket_Event(void)
{
    SOPC_LooperEvent* pSocketEvent = NULL;
    SOPC_ReturnStatus status = SOPC_AsyncQueue_NonBlockingDequeue(socketsInputEvents, (void**) &pSocketEvent);
    if (SOPC_STATUS_OK == status)
    {
        printf("SC_Server_Reverse: unexpected socket event %" PRIi32 "\n", pSocketEvent->event);
    }
    ck_assert_int_eq(SOPC_STATUS_WOULD_BLOCK, status);
}

/**
 * \brief Checks a message written on the simulated socket: its type,
 *        and its TCP error code for an ERR message. Frees the event.
 *
 * \param pSocketEvent  Socket event of the message
 * \param pMsgType      Expected message type: "RHE", "ACK" or "ERR"
 * \param expErrorCode  Expected TCP error code of an ERR message, unused otherwise
 */
static void Check_Msg(SOPC_LooperEvent* const pSocketEvent,
                      const char* const pMsgType,
                      const SOPC_StatusCode expErrorCode)
{
    ck_assert_int_eq(SOCKET_WRITE, pSocketEvent->event);
    ck_assert_uint_eq(socketIdx, pSocketEvent->eltId);
    SOPC_Buffer* pBuffer = (SOPC_Buffer*) pSocketEvent->params;
    ck_assert_ptr_nonnull(pBuffer);
    ck_assert_uint_ge(pBuffer->length, SOPC_TCP_UA_HEADER_LENGTH);
    ck_assert_int_eq(0, memcmp(pBuffer->data, pMsgType, MSG_TYPE_LENGTH));
    if (0 == strcmp("ERR", pMsgType))
    {
        ck_assert_uint_ge(pBuffer->length, SOPC_TCP_UA_ERR_MIN_MSG_LENGTH);
        // TCP error code follows the header
        SOPC_StatusCode errorCode = 0;
        SOPC_ReturnStatus status = SOPC_Buffer_SetPosition(pBuffer, SOPC_TCP_UA_HEADER_LENGTH);
        if (SOPC_STATUS_OK == status)
        {
            status = SOPC_UInt32_Read(&errorCode, pBuffer, 0);
        }
        ck_assert_int_eq(SOPC_STATUS_OK, status);
        ck_assert_uint_eq(expErrorCode, errorCode);
    }
    SOPC_Buffer_Delete(pBuffer);
    SOPC_Free(pSocketEvent);
}

/**
 * \brief Waits for a message written on the simulated socket and checks it (see Check_Msg).
 *
 * \param pMsgType      Expected message type: "RHE", "ACK" or "ERR"
 * \param expErrorCode  Expected TCP error code of an ERR message, unused otherwise
 */
static void Check_Written_Msg(const char* const pMsgType, const SOPC_StatusCode expErrorCode)
{
    Check_Msg(Wait_Socket_Event(SOCKET_WRITE), pMsgType, expErrorCode);
}

/**
 * \brief Waits for the reverse socket connection request to sClientUrl.
 *
 * \return The secure connection index of the request
 */
static uint32_t Wait_Reverse_Socket_Request(void)
{
    SOPC_LooperEvent* pSocketEvent = Wait_Socket_Event(SOCKET_CREATE_CONNECTION);
    ck_assert_ptr_nonnull((void*) pSocketEvent->params);
    ck_assert_str_eq(sClientUrl, (const char*) pSocketEvent->params);
    uint32_t scIdx = pSocketEvent->eltId;
    SOPC_Free((void*) pSocketEvent->params);
    SOPC_Free(pSocketEvent);
    return scIdx;
}

/**
 * \brief Simulates the reverse socket connection and checks that ReverseHello is sent.
 *
 * \param scIdx  Secure connection index of the reverse socket connection request
 */
static void Connect_Reverse_Socket(const uint32_t scIdx)
{
    SOPC_ReturnStatus status =
        SOPC_EventHandler_Post(socketsEventHandler, SOCKET_CREATED, scIdx, (uintptr_t) NULL, socketIdx);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    status = SOPC_EventHandler_Post(socketsEventHandler, SOCKET_CONNECTION, scIdx, (uintptr_t) NULL, socketIdx);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    Check_Written_Msg("RHE", 0);
}

/**
 * \brief Checks that the server closes the connection with ERR Bad_Timeout on the timeout expiry,
 *        and attempts a new reverse connection.
 *
 * \param startTime  Time taken before the event that starts the timeout
 * \param timeoutMs  Expected timeout
 */
static void Check_Timeout_Close_And_Retry(const SOPC_TimeReference startTime, const uint32_t timeoutMs)
{
    SOPC_LooperEvent* pSocketEvent = NULL;
    WaitEventTimeout(socketsInputEvents, (void**) &pSocketEvent, timeoutMs + EXPIRY_MAX_DELAY_MS);
    ck_assert_ptr_nonnull(pSocketEvent);
    ck_assert_uint_ge(SOPC_TimeReference_GetCurrent() - startTime, timeoutMs - EARLY_MARGIN_MS);
    Check_Msg(pSocketEvent, "ERR", OpcUa_BadTimeout);
    pSocketEvent = Wait_Socket_Event(SOCKET_CLOSE);
    ck_assert_uint_eq(socketIdx, pSocketEvent->eltId);
    SOPC_Free(pSocketEvent);
    // New reverse connection after SOPC_REVERSE_CONNECTION_RETRY_DELAY_MS:
    // only the request is checked, its connection index is not used
    SOPC_UNUSED_RESULT(Wait_Reverse_Socket_Request());
}

/**
 * \brief Test fixture: initializes the toolkit, configures an endpoint with a reverse connection to sClientUrl
 *        and opens it.
 */
static void Setup_Server_Reverse(void)
{
    SOPC_Log_Configuration logConfiguration = SOPC_Common_GetDefaultLogConfiguration();
    logConfiguration.logSysConfig.fileSystemLogConfig.logDirPath = "./check_sc_server_reverse_logs/";
    logConfiguration.logLevel = SOPC_LOG_LEVEL_DEBUG;
    SOPC_ReturnStatus status = SOPC_Common_Initialize(&logConfiguration, NULL);
    ck_assert_int_eq(SOPC_STATUS_OK, status);

    status = SOPC_Toolkit_Initialize(NULL);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    Check_SC_Init();

    memset(&serverConfig, 0, sizeof(serverConfig));
    status = SOPC_String_AttachFromCstring(&serverConfig.serverDescription.ApplicationUri, sServerUri);
    ck_assert_int_eq(SOPC_STATUS_OK, status);

    // Endpoint without listener and with 1 reverse connection to a client
    memset(&epConfig, 0, sizeof(epConfig));
    epConfig.serverConfigPtr = &serverConfig;
    epConfig.endpointURL = sEndpointUrl;
    epConfig.nbSecuConfigs = NB_SECU_CONFIGS;
    status =
        SOPC_String_AttachFromCstring(&epConfig.secuConfigurations[0].securityPolicy, SOPC_SecurityPolicy_None_URI);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    epConfig.secuConfigurations[0].securityModes = SOPC_SECURITY_MODE_NONE_MASK;
    epConfig.noListening = true;
    epConfig.nbClientsToConnect = NB_CLIENTS_TO_CONNECT;
    epConfig.clientsToConnect[0].clientEndpointURL = sClientUrl;

    epConfigIdx = SOPC_ToolkitServer_AddEndpointConfig(&epConfig);
    ck_assert_uint_ne(0, epConfigIdx);
    status = SOPC_ToolkitServer_Configured();
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    // Notify SC layer that server configuration is locked (done by services layer in toolkit)
    status = SOPC_SecureChannels_EnqueueEvent(SE_TO_SCS_SERVER_CONFIGURED, 0, (uintptr_t) true, 0);
    ck_assert_int_eq(SOPC_STATUS_OK, status);

    status = SOPC_SecureChannels_EnqueueEvent(EP_OPEN, epConfigIdx, (uintptr_t) NULL, 0);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
}

/**
 * \brief Test fixture: closes the endpoint and waits for the end of its closure before clearing the toolkit.
 */
static void Clear_Server_Reverse(void)
{
    SOPC_ReturnStatus status = SOPC_SecureChannels_EnqueueEvent(EP_CLOSE, epConfigIdx, (uintptr_t) NULL, 0);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    SOPC_LooperEvent* pEvent = NULL;
    WaitEvent(servicesEvents->events, (void**) &pEvent);
    ck_assert_ptr_nonnull(pEvent);
    ck_assert_int_eq(EP_CLOSED, pEvent->event);
    ck_assert_uint_eq(epConfigIdx, pEvent->eltId);
    SOPC_Free(pEvent);
    // Each test ends with a pending reverse connection request (Check_Timeout_Close_And_Retry):
    // EP_CLOSE requests its closure as next event, so it is closed after the EP_CLOSED notification
    pEvent = Wait_Socket_Event(SOCKET_CLOSE);
    SOPC_Free(pEvent);
    Check_No_Socket_Event();

    SOPC_Toolkit_Clear();
    Check_SC_Clear();
}

/* Client pauses after ReverseHello longer than SOPC_SC_CONNECTION_TIMEOUT_MS, then sends Hello:
 * no ERR during the pause, then SOPC_SC_CONNECTION_TIMEOUT_MS bounds the establishment again. */
START_TEST(test_pause_after_rhe_then_hello)
{
    uint32_t scIdx = Wait_Reverse_Socket_Request();
    Connect_Reverse_Socket(scIdx);

    // Pause of the client: no event to wait for
    SOPC_Sleep(SOPC_SC_CONNECTION_TIMEOUT_MS + PAUSE_EXTRA_MS);
    Check_No_Socket_Event();

    const SOPC_TimeReference helloTime = SOPC_TimeReference_GetCurrent();
    SOPC_ReturnStatus status = Simulate_Received_Message(scIdx, sHelloMsg);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    Check_Written_Msg("ACK", 0);

    // No OPN: establishment timer (restarted on Hello) expires before wait for Hello timer would have
    Check_Timeout_Close_And_Retry(helloTime, SOPC_SC_CONNECTION_TIMEOUT_MS);
}
END_TEST

/* Client never sends Hello:
 * - ERR Bad_Timeout after SOPC_REVERSE_CONNECTION_WAIT_HELLO_TIMEOUT_MS, not after SOPC_SC_CONNECTION_TIMEOUT_MS
 * - then a new reverse connection is attempted. */
START_TEST(test_wait_hello_timeout)
{
    uint32_t scIdx = Wait_Reverse_Socket_Request();
    const SOPC_TimeReference connectionTime = SOPC_TimeReference_GetCurrent();
    Connect_Reverse_Socket(scIdx);

    Check_Timeout_Close_And_Retry(connectionTime, SOPC_REVERSE_CONNECTION_WAIT_HELLO_TIMEOUT_MS);
}
END_TEST

/**
 * \brief Simulates the reception of an OPN request by the server.
 *
 * \param scIdx          Secure connection index
 * \param pScIdHex       SC id: OPN_REQ_NO_SC_ID for an Issue request, SC id returned by the server for a Renew request
 * \param pSeqNumHex     SeqNum and RequestId
 * \param pTypeHex       OPN_REQ_TYPE_ISSUE or OPN_REQ_TYPE_RENEW
 * \param pLifetimeHex   RequestedLifetime
 */
static void Send_OPN_Req(const uint32_t scIdx,
                         const char* const pScIdHex,
                         const char* const pSeqNumHex,
                         const char* const pTypeHex,
                         const char* const pLifetimeHex)
{
    char msg[OPN_REQ_MSG_SIZE] = {0};
    int res =
        snprintf(msg, sizeof(msg), "%s%s%s%s%s%s%s%s", OPN_REQ_MSG_HEADER, pScIdHex, OPN_REQ_SECU_HEADER, pSeqNumHex,
                 OPN_REQ_BODY_BEFORE_REQUEST_TYPE, pTypeHex, OPN_REQ_BODY_BEFORE_LIFETIME, pLifetimeHex);
    ck_assert_int_eq((int) sizeof(msg) - 1, res);
    SOPC_ReturnStatus status = Simulate_Received_Message(scIdx, msg);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
}

/**
 * \brief Waits for an OPN response written on the simulated socket, checks its RevisedLifetime
 *        and returns its SC id. Frees the event.
 *
 * \param expLifetime    Expected RevisedLifetime in milliseconds
 * \param[out] pScIdHex  SC id of the response: SC_ID_HEX_LENGTH hexadecimal characters, not NUL-terminated
 */
static void Check_OPN_Resp_Lifetime(const uint32_t expLifetime, char* const pScIdHex)
{
    SOPC_LooperEvent* pEvent = Wait_Socket_Event(SOCKET_WRITE);
    SOPC_Buffer* pBuffer = (SOPC_Buffer*) pEvent->params;
    ck_assert_ptr_nonnull(pBuffer);
    ck_assert_uint_ge(pBuffer->length, SOPC_TCP_UA_HEADER_LENGTH + OPN_RESP_REVISED_LIFETIME_FROM_END);
    ck_assert_int_eq(0, memcmp(pBuffer->data, "OPN", MSG_TYPE_LENGTH));
    // SC id follows the TCP UA header
    SOPC_ReturnStatus status =
        SOPC_HelperEncode_Hex(pBuffer->data + SOPC_TCP_UA_HEADER_LENGTH, pScIdHex, sizeof(uint32_t));
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    uint32_t revisedLifetime = 0;
    status = SOPC_Buffer_SetPosition(pBuffer, pBuffer->length - OPN_RESP_REVISED_LIFETIME_FROM_END);
    if (SOPC_STATUS_OK == status)
    {
        status = SOPC_UInt32_Read(&revisedLifetime, pBuffer, 0);
    }
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    ck_assert_uint_eq(expLifetime, revisedLifetime);
    SOPC_Buffer_Delete(pBuffer);
    SOPC_Free(pEvent);
}

/* Client requests a token lifetime on Issue, then on Renew (see requestedLifetimeCases):
 * the server revises it within the bounds in both OPN responses. */
START_TEST(test_opn_revised_lifetime_bounded)
{
    // Zero-initialized: NUL-terminated after Check_OPN_Resp_Lifetime
    char scIdHex[SC_ID_HEX_LENGTH + 1] = {0};
    char renewScIdHex[SC_ID_HEX_LENGTH + 1] = {0};

    uint32_t scIdx = Wait_Reverse_Socket_Request();
    Connect_Reverse_Socket(scIdx);
    SOPC_ReturnStatus status = Simulate_Received_Message(scIdx, sHelloMsg);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    Check_Written_Msg("ACK", 0);

    Send_OPN_Req(scIdx, OPN_REQ_NO_SC_ID, OPN_REQ_ISSUE_SEQ_NUM, OPN_REQ_TYPE_ISSUE,
                 requestedLifetimeCases[_i].issueRequestedHex);
    // Established SC: the new reverse connection (pending at teardown) is requested as next event,
    // so before the OPN response is written
    SOPC_UNUSED_RESULT(Wait_Reverse_Socket_Request());
    Check_OPN_Resp_Lifetime(requestedLifetimeCases[_i].issueRevised, scIdHex);

    SOPC_LooperEvent* pEvent = Check_Service_Event_Received(EP_CONNECTED, epConfigIdx, scIdx);
    ck_assert_ptr_nonnull(pEvent);
    SOPC_Free(pEvent);

    Send_OPN_Req(scIdx, scIdHex, OPN_REQ_RENEW_SEQ_NUM, OPN_REQ_TYPE_RENEW,
                 requestedLifetimeCases[_i].renewRequestedHex);
    Check_OPN_Resp_Lifetime(requestedLifetimeCases[_i].renewRevised, renewScIdHex);
    ck_assert_str_eq(scIdHex, renewScIdHex);

    // Close the SC because the teardown expects only the pending reverse connection
    status = SOPC_EventHandler_Post(socketsEventHandler, SOCKET_FAILURE, scIdx, (uintptr_t) NULL, socketIdx);
    ck_assert_int_eq(SOPC_STATUS_OK, status);
    pEvent = Check_Service_Event_Received(SC_DISCONNECTED, scIdx, OpcUa_BadSecureChannelClosed);
    ck_assert_ptr_nonnull(pEvent);
    SOPC_Free(pEvent);
}
END_TEST

static Suite* tests_make_suite_server_reverse(void)
{
    Suite* s = suite_create("SC layer: server reverse connection timeouts and token lifetime");
    TCase* tc = tcase_create("Wait for Hello after ReverseHello");
    tcase_add_checked_fixture(tc, Setup_Server_Reverse, Clear_Server_Reverse);
    tcase_set_timeout(tc, TEST_CASE_TIMEOUT_S);
    tcase_add_test(tc, test_pause_after_rhe_then_hello);
    tcase_add_test(tc, test_wait_hello_timeout);
    suite_add_tcase(s, tc);

    tc = tcase_create("Token lifetime revised by the server");
    tcase_add_checked_fixture(tc, Setup_Server_Reverse, Clear_Server_Reverse);
    tcase_add_loop_test(tc, test_opn_revised_lifetime_bounded, 0,
                        (int) (sizeof(requestedLifetimeCases) / sizeof(requestedLifetimeCases[0])));
    suite_add_tcase(s, tc);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(tests_make_suite_server_reverse());
    srunner_run_all(sr, CK_NORMAL);
    int numberFailed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (0 == numberFailed) ? EXIT_SUCCESS : EXIT_FAILURE;
}
