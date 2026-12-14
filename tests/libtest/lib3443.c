/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
 *
 * This software is licensed as described in the file COPYING, which
 * you should have received as part of this distribution. The terms
 * are also available at https://curl.se/docs/copyright.html.
 *
 * You may opt to use, copy, modify, merge, publish, distribute and/or sell
 * copies of the Software, and permit persons to whom the Software is
 * furnished to do so, under the terms of the COPYING file.
 *
 * This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
 * KIND, either express or implied.
 *
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/
#include "first.h"

#ifdef USE_OPENSSL

#include <openssl/ssl.h>

/* The server certificate is past its validity period. Have the handshake
   accept it regardless, the way it was accepted while that period lasted. */
static CURLcode t3443_ssl_ctx_cb(CURL *curl, void *ssl_ctx, void *clientp)
{
  SSL_CTX *ctx = (SSL_CTX *)ssl_ctx;
  (void)curl;
  (void)clientp;
  X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(ctx),
                              X509_V_FLAG_NO_CHECK_TIME);
  return CURLE_OK;
}

static CURLcode test_lib3443(const char *URL)
{
  CURL *curl = NULL;
  CURLcode result = CURLE_OK;

  global_init(CURL_GLOBAL_ALL);

  easy_init(curl);
  easy_setopt(curl, CURLOPT_URL, URL);
  easy_setopt(curl, CURLOPT_CAINFO, libtest_arg2);
  easy_setopt(curl, CURLOPT_VERBOSE, 1L);

  /* a full handshake that verifies the peer and caches the TLS session */
  easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, t3443_ssl_ctx_cb);
  result = curl_easy_perform(curl);
  if(result) {
    curl_mfprintf(stderr, "first transfer failed: %d\n", (int)result);
    goto test_cleanup;
  }

  /* A new connection without the exception. Resuming the cached session would
     skip the verification that now has to fail. */
  easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, NULL);
  easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
  result = curl_easy_perform(curl);
  if(result == CURLE_PEER_FAILED_VERIFICATION)
    result = CURLE_OK;
  else {
    curl_mfprintf(stderr, "second transfer returned %d, expected %d\n",
                  (int)result, (int)CURLE_PEER_FAILED_VERIFICATION);
    result = TEST_ERR_FAILURE;
  }

test_cleanup:

  curl_easy_cleanup(curl);
  curl_global_cleanup();

  return result;
}

#else /* !USE_OPENSSL */
static CURLcode test_lib3443(const char *URL)
{
  (void)URL;
  return CURLE_OK;
}
#endif
