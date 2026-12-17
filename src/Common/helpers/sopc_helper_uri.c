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

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sopc_assert.h"
#include "sopc_helper_string.h"
#include "sopc_helper_uri.h"
#include "sopc_mem_alloc.h"

#define URI_PREFIX_SEP "://"
#define URI_HOSTNAME_SEP ':'
#define URI_PATH_SEP '/'

#define URI_OPEN_BRACKET '['
#define URI_CLOSE_BRACKET ']'

/* Characters that end the host: a hostname or an IPv4 address ends at ':', an IP literal ends at ']'.
 * The other characters of each set are not allowed in the host. */
#define URI_HOST_END_CHARS ":[]/"
#define URI_IP_LITERAL_END_CHARS "[]/"

#define URI_PORT_DIGITS "0123456789"
#define URI_PORT_BASE 10

#define TCPUA_PREFIX ((const char*) "opc.tcp")
#define UDPUA_PREFIX ((const char*) "opc.udp")
#define ETHUA_PREFIX ((const char*) "opc.eth")
#define MQTTUA_PREFIX ((const char*) "MqttUa")

/**
 * Match prefix with SOPC existing prefix set the type with a SOPC_UriType and return true otherwise return false
 */
static SOPC_ReturnStatus getUriTypeFromEnum(char** prefix, SOPC_UriType* type);

/**
 * Return a newly allocated copy of the len first characters of start, or NULL if the allocation fails.
 */
static char* copySubstring(const char* start, size_t len);

/**
 * Extract prefix or port from given URI depending on sep_match
 * Must take a *pCursor which strictly start at the beginning of the sequence and a port or prefix with *port or *prefix
 * pointing to NULL.
 * uriSwitch specify if we are looking for a port or a prefix.
 * In case of failure parameters are not modified
 */
static SOPC_ReturnStatus getUriPrefixOrPort(const char** ppCursor,
                                            char** ppFind,
                                            const char* sep_match,
                                            SOPC_UriSwitch uriSwitch);

static char* copySubstring(const char* start, size_t len)
{
    char* res = SOPC_Calloc(len + 1, sizeof(char));
    if (NULL != res)
    {
        memcpy(res, start, len);
    }
    return res;
}

SOPC_ReturnStatus SOPC_Helper_URI_LocateHostPort(const char* hostPort,
                                                 size_t* hostIdx,
                                                 size_t* hostLength,
                                                 size_t* portIdx,
                                                 size_t* portLength)
{
    if (NULL == hostPort || NULL == hostIdx || NULL == hostLength || NULL == portIdx || NULL == portLength)
    {
        return SOPC_STATUS_INVALID_PARAMETERS;
    }

    SOPC_ReturnStatus status = SOPC_STATUS_INVALID_PARAMETERS;
    size_t nbDigits = 0;
    char portEnd = '\0';
    uint16_t port = 0;

    /* An IP literal (IPv6 address) is enclosed in brackets because it contains ':' (RFC 3986 section 3.2.2) */
    const bool isIpLiteral = (URI_OPEN_BRACKET == hostPort[0]);
    const size_t hostStart = isIpLiteral ? 1 : 0;
    const size_t len = strcspn(&hostPort[hostStart], isIpLiteral ? URI_IP_LITERAL_END_CHARS : URI_HOST_END_CHARS);
    size_t sepIdx = hostStart + len;
    if (isIpLiteral && URI_CLOSE_BRACKET == hostPort[sepIdx])
    {
        ++sepIdx;
    }
    /* Note: if an IP literal has no closing bracket, hostPort[sepIdx] is not ':' => status will be invalid parameter */
    if (0 != len && URI_HOSTNAME_SEP == hostPort[sepIdx])
    {
        /* The port ends at the end of the string or at the path. Requiring a digit first prevents strtoul from
         * accepting leading spaces and a sign. */
        nbDigits = strspn(&hostPort[sepIdx + 1], URI_PORT_DIGITS);
        portEnd = hostPort[sepIdx + 1 + nbDigits];
        if (0 != nbDigits && ('\0' == portEnd || URI_PATH_SEP == portEnd))
        {
            status = SOPC_strtouint16_t(&hostPort[sepIdx + 1], &port, URI_PORT_BASE, portEnd);
        }
    }
    if (SOPC_STATUS_OK != status || 0 == port)
    {
        status = SOPC_STATUS_INVALID_PARAMETERS;
    }
    if (SOPC_STATUS_OK == status)
    {
        *hostIdx = hostStart;
        *hostLength = len;
        *portIdx = sepIdx + 1;
        *portLength = nbDigits;
    }
    return status;
}

static SOPC_ReturnStatus getUriPrefixOrPort(const char** ppCursor,
                                            char** ppFind,
                                            const char* sep_match,
                                            SOPC_UriSwitch uriSwitch)
{
    if (NULL == ppCursor || NULL == *ppCursor || NULL == ppFind || NULL != *ppFind || NULL == sep_match)
    {
        return (SOPC_STATUS_INVALID_PARAMETERS);
    }

    const char* start = *ppCursor;
    const char* pCursor = *ppCursor;
    SOPC_ReturnStatus res = SOPC_STATUS_OK;
    char* resStr = NULL;
    size_t len = 0;

    pCursor = strstr(start, sep_match);
    if (SOPC_URI_PREFIX == uriSwitch)
    {
        if (NULL == pCursor)
        {
            res = SOPC_STATUS_INVALID_PARAMETERS;
        }
    }
    else if (SOPC_URI_PORT == uriSwitch)
    {
        if (NULL == pCursor)
        {
            pCursor = start + strlen(start);
        }
    }
    else
    {
        SOPC_ASSERT(false && "Unknown uriSwitch");
    }

    if (SOPC_STATUS_OK == res)
    {
        if (pCursor > start)
        {
            len = (size_t)(pCursor - start);
        }
        else
        {
            res = SOPC_STATUS_INVALID_PARAMETERS;
        }
    }

    if (SOPC_STATUS_OK == res)
    {
        resStr = SOPC_Calloc(len + 1, sizeof(char));
        if (NULL == resStr)
        {
            res = SOPC_STATUS_OUT_OF_MEMORY;
        }
    }

    if (SOPC_STATUS_OK == res)
    {
        resStr = strncpy(resStr, start, len);
        pCursor += strlen(sep_match);
        *ppFind = resStr;
        *ppCursor = pCursor;
    }
    return (res);
}

static SOPC_ReturnStatus getUriTypeFromEnum(char** prefix, SOPC_UriType* type)
{
    if (strncmp(*prefix, TCPUA_PREFIX, (strlen(*prefix) + 1)) == 0)
    {
        *type = SOPC_URI_TCPUA;
        return (SOPC_STATUS_OK);
    }
    else if (strncmp(*prefix, UDPUA_PREFIX, (strlen(*prefix) + 1)) == 0)
    {
        *type = SOPC_URI_UDPUA;
        return (SOPC_STATUS_OK);
    }
    else if (strncmp(*prefix, ETHUA_PREFIX, (strlen(*prefix) + 1)) == 0)
    {
        *type = SOPC_URI_ETHUA;
        return (SOPC_STATUS_OK);
    }
    else if (strncmp(*prefix, MQTTUA_PREFIX, (strlen(*prefix) + 1)) == 0)
    {
        *type = SOPC_URI_MQTTUA;
        return (SOPC_STATUS_OK);
    }
    return (SOPC_STATUS_INVALID_PARAMETERS);
}

SOPC_ReturnStatus SOPC_Helper_URI_SplitUri(const char* uri, SOPC_UriType* type, char** hostname, char** port)
{
    if (NULL == uri || NULL == hostname || NULL == port || NULL != *port || NULL != *hostname)
    {
        return (SOPC_STATUS_INVALID_PARAMETERS);
    }
    if (strlen(uri) + 4 > TCP_UA_MAX_URL_LENGTH) // Encoded value shall be less than 4096 byte
    {
        return (SOPC_STATUS_INVALID_PARAMETERS);
    }

    /* *pCursor is a tmp copy to the uri. its purpose is to run through the URI
     * Its pos must be at the beginning of each sequence and must be strictly after the last separator found */
    const char* pCursor = uri;
    char* prefix = NULL;
    size_t hostIdx = 0;
    size_t hostLength = 0;
    size_t portIdx = 0;
    size_t portLength = 0;
    SOPC_ReturnStatus result = SOPC_STATUS_OK;

    if (SOPC_STATUS_OK == result)
    {
        result = getUriPrefixOrPort(&pCursor, &prefix, URI_PREFIX_SEP, SOPC_URI_PREFIX);
    }
    if (SOPC_STATUS_OK == result)
    {
        result = SOPC_Helper_URI_LocateHostPort(pCursor, &hostIdx, &hostLength, &portIdx, &portLength);
    }
    if (SOPC_STATUS_OK == result)
    {
        *hostname = copySubstring(&pCursor[hostIdx], hostLength);
        *port = copySubstring(&pCursor[portIdx], portLength);
        if (NULL == *hostname || NULL == *port)
        {
            result = SOPC_STATUS_OUT_OF_MEMORY;
        }
    }
    if (SOPC_STATUS_OK == result)
    {
        result = getUriTypeFromEnum(&prefix, type);
    }
    SOPC_Free(prefix);
    if (SOPC_STATUS_OK != result)
    {
        SOPC_Free(*hostname);
        SOPC_Free(*port);
        *hostname = NULL;
        *port = NULL;
    }
    return (result);
}
