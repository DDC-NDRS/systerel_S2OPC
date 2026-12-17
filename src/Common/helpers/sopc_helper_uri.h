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
 * \brief Split an OPC UA URI into its type, host and port, or locate its host and port.
 */

#ifndef SOPC_HELPER_URI_H_
#define SOPC_HELPER_URI_H_
#define TCP_UA_MAX_URL_LENGTH 4096

#include <stdbool.h>
#include <stddef.h>

#include "sopc_enums.h"

typedef enum SOPC_UriSwitch
{
    SOPC_URI_PREFIX = 0,
    SOPC_URI_PORT,
} SOPC_UriSwitch;

typedef enum SOPC_UriType
{
    SOPC_URI_UNDETERMINED = 0,
    SOPC_URI_TCPUA,
    SOPC_URI_UDPUA,
    SOPC_URI_ETHUA,
    SOPC_URI_MQTTUA
} SOPC_UriType;

/**
 * \brief Split an URI of the form "<prefix>://<host>:<port>[/<path>]" into its type, host and port.
 *
 * The host is a hostname, an IPv4 address or an IPv6 address in brackets (IP literal, RFC 3986 section 3.2.2).
 * The port is a decimal number in range 1-65535. The function ignores the path.
 *
 * \param uri           The URI to split, at most TCP_UA_MAX_URL_LENGTH - 4 characters
 * \param[out] type     The URI type deduced from the prefix
 * \param[out] hostname The newly allocated host, without brackets. It must be NULL on call.
 *                      The caller frees it with #SOPC_Free.
 * \param[out] port     The newly allocated port. It must be NULL on call. The caller frees it with #SOPC_Free.
 *
 * \return SOPC_STATUS_OK in case of success, SOPC_STATUS_OUT_OF_MEMORY if an allocation fails,
 *         SOPC_STATUS_INVALID_PARAMETERS otherwise. In case of failure, the parameters are not modified.
 */
SOPC_ReturnStatus SOPC_Helper_URI_SplitUri(const char* uri, SOPC_UriType* type, char** hostname, char** port);

/**
 * \brief Locate the host and the port in "<host>:<port>[/<path>]" without allocation.
 *
 * The host is a hostname, an IPv4 address or an IPv6 address in brackets (IP literal, RFC 3986 section 3.2.2).
 * The port is a decimal number in range 1-65535, followed by the end of the string or by '/'.
 *
 * \param hostPort        The part of the URI that follows the prefix separator "://"
 * \param[out] hostIdx    The index of the host in \p hostPort, after the opening bracket of an IP literal
 * \param[out] hostLength The length of the host, without brackets
 * \param[out] portIdx    The index of the port in \p hostPort. The port separator ':' is at \p portIdx - 1.
 * \param[out] portLength The number of digits of the port
 *
 * \return SOPC_STATUS_OK if \p hostPort is valid, SOPC_STATUS_INVALID_PARAMETERS otherwise.
 *         In case of failure, the outputs are not modified.
 */
SOPC_ReturnStatus SOPC_Helper_URI_LocateHostPort(const char* hostPort,
                                                 size_t* hostIdx,
                                                 size_t* hostLength,
                                                 size_t* portIdx,
                                                 size_t* portLength);

#endif /* SOPC_HELPER_URI_H_ */
