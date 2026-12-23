/* Copyright (C) 2026 PingCAP. SPDX-License-Identifier: GPL-2.0-only */
/* Unit tests for the built-in portable SM3 implementation and OpenSSL
   cross-check. Includes the plugin source directly to keep public ABI clean. */
#define TIDB_SM3_USE_BUILTIN 1
#include "../../plugins/auth/tidb_sm3_pw.c"

#include <stdio.h>
#include <stdlib.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/evp.h>
#endif

static int check_hex(const char *label, const unsigned char *data, size_t len,
                     const char *expected_hex)
{
  unsigned char out[TIDB_SM3_DIGEST_LEN];
  char hex[TIDB_SM3_DIGEST_LEN * 2 + 1];
  static const char digits[]= "0123456789abcdef";
  unsigned int i;

  if (sm3_digest(data, len, out))
  {
    fprintf(stderr, "FAIL %s: sm3_digest returned error\n", label);
    return 1;
  }
  for (i= 0; i < TIDB_SM3_DIGEST_LEN; i++)
  {
    hex[i * 2]= digits[out[i] >> 4];
    hex[i * 2 + 1]= digits[out[i] & 0x0f];
  }
  hex[TIDB_SM3_DIGEST_LEN * 2]= '\0';
  if (strcmp(hex, expected_hex) != 0)
  {
    fprintf(stderr, "FAIL %s: expected %s got %s\n", label, expected_hex, hex);
    return 1;
  }
  return 0;
}

int main(void)
{
  unsigned char abcd64[64];
  unsigned char buf[1000];
  unsigned char wipe_buf[64];
  unsigned int i;

  if (strcmp(tidb_sm3_password_client_plugin.name, "tidb_sm3_password") != 0 ||
      tidb_sm3_password_client_plugin.type != MYSQL_CLIENT_AUTHENTICATION_PLUGIN ||
      tidb_sm3_password_client_plugin.hash_password_bin != NULL)
  {
    fprintf(stderr, "FAIL plugin metadata check\n");
    return 1;
  }

  for (i= 0; i < 16; i++)
    memcpy(abcd64 + i * 4, "abcd", 4);

  /* Official GB/T 32905-2016 vectors and UTF-8 fixture vector. */
  if (check_hex("empty", (const unsigned char *)"", 0,
                "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b") ||
      check_hex("null_empty", NULL, 0,
                "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b") ||
      check_hex("abc", (const unsigned char *)"abc", 3,
                "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0") ||
      check_hex("abcd16", abcd64, sizeof(abcd64),
                "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732") ||
      check_hex("utf8", (const unsigned char *)"\xe5\xb9\xb3\xe5\x87\xaf-test-123", 15,
                "d05c09af79741b63082069bc7e7c1b7615c6236282f757c3ab0bf73ba5ee3697"))
    return 1;

  memset(wipe_buf, 0xa5, sizeof(wipe_buf));
  sm3_secure_zero(wipe_buf, sizeof(wipe_buf));
  for (i= 0; i < sizeof(wipe_buf); i++)
  {
    if (wipe_buf[i] != 0)
    {
      fprintf(stderr, "FAIL sm3_secure_zero at byte %u\n", i);
      return 1;
    }
  }

#ifdef HAVE_OPENSSL
  {
    const EVP_MD *md= EVP_get_digestbyname("SM3");
    if (md)
    {
      static const size_t extra_lens[]= { 300, 511, 512, 513, 1000 };
      size_t len;

      for (i= 0; i < sizeof(buf); i++)
        buf[i]= (unsigned char)((i * 37U + 13U) & 0xffU);

      /* Cross-check every padding boundary from 0..256 plus larger inputs. */
      for (len= 0; len <= 256; len++)
      {
        unsigned char builtin_out[TIDB_SM3_DIGEST_LEN];
        unsigned char evp_out[EVP_MAX_MD_SIZE];
        unsigned int evp_len= 0;

        if (sm3_digest(buf, len, builtin_out) ||
            EVP_Digest(buf, len, evp_out, &evp_len, md, NULL) != 1 ||
            evp_len != TIDB_SM3_DIGEST_LEN ||
            memcmp(builtin_out, evp_out, TIDB_SM3_DIGEST_LEN) != 0)
        {
          fprintf(stderr, "FAIL OpenSSL SM3 cross-check at len=%zu\n", len);
          return 1;
        }
      }
      for (i= 0; i < sizeof(extra_lens) / sizeof(extra_lens[0]); i++)
      {
        unsigned char builtin_out[TIDB_SM3_DIGEST_LEN];
        unsigned char evp_out[EVP_MAX_MD_SIZE];
        unsigned int evp_len= 0;

        len= extra_lens[i];
        if (sm3_digest(buf, len, builtin_out) ||
            EVP_Digest(buf, len, evp_out, &evp_len, md, NULL) != 1 ||
            evp_len != TIDB_SM3_DIGEST_LEN ||
            memcmp(builtin_out, evp_out, TIDB_SM3_DIGEST_LEN) != 0)
        {
          fprintf(stderr, "FAIL OpenSSL SM3 cross-check at len=%zu\n", len);
          return 1;
        }
      }
    }
    ERR_clear_error();
  }
#endif

  printf("PASS sm3_digest_test\n");
  return 0;
}
