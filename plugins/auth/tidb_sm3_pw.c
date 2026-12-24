/* Copyright (C) 2026 PingCAP.
   SPDX-License-Identifier: LGPL-2.1-or-later

   Implements the tidb_sm3_password wire contract independently. Passwords
   are caller-provided bytes, without character conversion or normalization.
   The authentication driver verifies TLS before transmitting any response. */

#include <ma_global.h>
#include <mysql.h>
#include <mysql/client_plugin.h>
#include <errmsg.h>
#include <limits.h>
#include <string.h>

#if defined(HAVE_OPENSSL) && !defined(TIDB_SM3_USE_BUILTIN)
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#else
#include <stdint.h>
#endif

#define TIDB_SM3_DIGEST_LEN 32

static void sm3_secure_zero(void *ptr, size_t len)
{
#if defined(HAVE_OPENSSL) && !defined(TIDB_SM3_USE_BUILTIN)
  OPENSSL_cleanse(ptr, len);
#else
  volatile unsigned char *p= (volatile unsigned char *)ptr;
  while (len--)
    *p++= 0;
#endif
}

#if !defined(HAVE_OPENSSL) || defined(TIDB_SM3_USE_BUILTIN)
/* Clean-room SM3 implementation per GB/T 32905-2016 / ISO/IEC 10118-3,
   used for TLS backends without native SM3 (GnuTLS and Windows Schannel). */

static uint32_t sm3_rotl32(uint32_t x, unsigned int n)
{
  n&= 31U;
  return n ? ((x << n) | (x >> (32U - n))) : x;
}

static uint32_t sm3_load_be32(const unsigned char *p)
{
  return ((uint32_t)p[0] << 24) |
         ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8)  |
         ((uint32_t)p[3]);
}

static void sm3_store_be32(unsigned char *p, uint32_t v)
{
  p[0]= (unsigned char)(v >> 24);
  p[1]= (unsigned char)(v >> 16);
  p[2]= (unsigned char)(v >> 8);
  p[3]= (unsigned char)(v);
}

static uint32_t sm3_p0(uint32_t x)
{
  return x ^ sm3_rotl32(x, 9U) ^ sm3_rotl32(x, 17U);
}

static uint32_t sm3_p1(uint32_t x)
{
  return x ^ sm3_rotl32(x, 15U) ^ sm3_rotl32(x, 23U);
}

static void sm3_compress(uint32_t state[8], const unsigned char block[64])
{
  uint32_t w[68];
  uint32_t a, b, c, d, e, f, g, h;
  unsigned int j;

  for (j= 0; j < 16U; j++)
    w[j]= sm3_load_be32(block + j * 4U);
  for (j= 16U; j < 68U; j++)
  {
    uint32_t x= w[j - 16U] ^ w[j - 9U] ^ sm3_rotl32(w[j - 3U], 15U);
    w[j]= sm3_p1(x) ^ sm3_rotl32(w[j - 13U], 7U) ^ w[j - 6U];
  }

  a= state[0];
  b= state[1];
  c= state[2];
  d= state[3];
  e= state[4];
  f= state[5];
  g= state[6];
  h= state[7];

  for (j= 0; j < 64U; j++)
  {
    uint32_t t= (j < 16U) ? 0x79cc4519U : 0x7a879d8aU;
    uint32_t a12= sm3_rotl32(a, 12U);
    uint32_t ss1= sm3_rotl32(a12 + e + sm3_rotl32(t, j), 7U);
    uint32_t ss2= ss1 ^ a12;
    uint32_t ff= (j < 16U) ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
    uint32_t gg= (j < 16U) ? (e ^ f ^ g) : ((e & f) | ((~e) & g));
    uint32_t tt1= ff + d + ss2 + (w[j] ^ w[j + 4U]);
    uint32_t tt2= gg + h + ss1 + w[j];

    d= c;
    c= sm3_rotl32(b, 9U);
    b= a;
    a= tt1;
    h= g;
    g= sm3_rotl32(f, 19U);
    f= e;
    e= sm3_p0(tt2);
  }

  state[0]^= a;
  state[1]^= b;
  state[2]^= c;
  state[3]^= d;
  state[4]^= e;
  state[5]^= f;
  state[6]^= g;
  state[7]^= h;

  sm3_secure_zero(w, sizeof(w));
}

static int sm3_digest(const unsigned char *data, size_t len,
                      unsigned char out[TIDB_SM3_DIGEST_LEN])
{
  uint32_t state[8]= {
    0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U,
    0xa96f30bcU, 0x163138aaU, 0xe38dee4dU, 0xb0fb0e4eU
  };
  unsigned char block[64];
  size_t offset= 0, rem;
  uint64_t bit_len;
  unsigned int i;

  while (len - offset >= 64U)
  {
    sm3_compress(state, data + offset);
    offset+= 64U;
  }

  rem= len - offset;
  memset(block, 0, sizeof(block));
  if (rem)
    memcpy(block, data + offset, rem);
  block[rem]= 0x80U;

  if (rem >= 56U)
  {
    sm3_compress(state, block);
    memset(block, 0, sizeof(block));
  }

  bit_len= ((uint64_t)len) << 3;
  sm3_store_be32(block + 56U, (uint32_t)(bit_len >> 32));
  sm3_store_be32(block + 60U, (uint32_t)(bit_len & 0xffffffffU));
  sm3_compress(state, block);

  for (i= 0; i < 8U; i++)
    sm3_store_be32(out + i * 4U, state[i]);

  sm3_secure_zero(block, sizeof(block));
  sm3_secure_zero(state, sizeof(state));
  return 0;
}
#else
static int sm3_digest(const unsigned char *data, size_t len,
                      unsigned char out[TIDB_SM3_DIGEST_LEN])
{
  unsigned char tmp[EVP_MAX_MD_SIZE];
  unsigned int digest_len= 0;
  const EVP_MD *algorithm;
  int rc= 1;

  /* Require the selected crypto module to supply SM3 even for empty input.
     Use checked EVP operations; the legacy ma_hash API has void results. */
  algorithm= EVP_get_digestbyname("SM3");
  if (algorithm &&
      EVP_Digest(data, len, tmp, &digest_len, algorithm, NULL) == 1 &&
      digest_len == TIDB_SM3_DIGEST_LEN)
  {
    memcpy(out, tmp, TIDB_SM3_DIGEST_LEN);
    rc= 0;
  }
  else
  {
    /* Do not leave a stale digest failure on the thread's OpenSSL queue. */
    ERR_clear_error();
  }
  sm3_secure_zero(tmp, sizeof(tmp));
  return rc;
}
#endif

static int sm3_authenticate(MYSQL_PLUGIN_VIO *vio, MYSQL *mysql)
{
  const char *password= mysql->passwd ? mysql->passwd : "";
  size_t password_len= strlen(password);
  unsigned char digest[TIDB_SM3_DIGEST_LEN], *packet;
  int length, rc;

  /* Consume the seed, but do not include it in this protocol's digest. The
     driver also uses this read to handle a switch or COM_CHANGE_USER. */
  if (vio->read_packet(vio, &packet) < 0)
    return CR_ERROR;

  if (password_len >= INT_MAX)
  {
    mysql->methods->set_error(mysql, CR_AUTH_PLUGIN_ERR, "HY000",
                              "SM3 authentication password is too long");
    return CR_ERROR;
  }

  if (sm3_digest((const unsigned char *)password, password_len, digest))
  {
    sm3_secure_zero(digest, sizeof(digest));
    mysql->methods->set_error(mysql, CR_AUTH_PLUGIN_ERR, "HY000",
                              "SM3 is unavailable in the selected crypto module");
    return CR_ERROR;
  }
  if (password_len)
    rc= vio->write_packet(vio, digest, TIDB_SM3_DIGEST_LEN);
  else
    rc= vio->write_packet(vio, (const unsigned char *)"", 1);
  sm3_secure_zero(digest, sizeof(digest));
  if (rc)
    return CR_ERROR;

  length= vio->read_packet(vio, &packet);
  if (length < 0)
    return CR_ERROR;  /* Preserve server ERR and transport errors. */
  if (length >= 7 && mysql->net.read_pos[0] == 0)
    return CR_OK_HANDSHAKE_COMPLETE;

  /* Only AuthMoreData(01 04) requests the original password. 03 is not
     part of this plugin's contract. Never introduce an RSA fallback. */
  if (length != 1 || mysql->net.read_pos[0] != 1 || packet[0] != 4)
    goto malformed;
  if (vio->write_packet(vio, (const unsigned char *)password,
                         (int)password_len + 1))
    return CR_ERROR;
  length= vio->read_packet(vio, &packet);
  if (length < 0)
    return CR_ERROR;
  if (length >= 7 && mysql->net.read_pos[0] == 0)
    return CR_OK_HANDSHAKE_COMPLETE;

malformed:
  mysql->methods->set_error(mysql, CR_MALFORMED_PACKET, "HY000",
                            "Unexpected SM3 authentication response");
  return CR_ERROR;
}

#ifndef PLUGIN_DYNAMIC
struct st_mysql_client_plugin_AUTHENTICATION tidb_sm3_password_client_plugin=
#else
MARIADB_CLIENT_PLUGIN_EXPORT struct st_mysql_client_plugin_AUTHENTICATION
    _mysql_client_plugin_declaration_=
#endif
{
  MYSQL_CLIENT_AUTHENTICATION_PLUGIN,
  MYSQL_CLIENT_AUTHENTICATION_PLUGIN_INTERFACE_VERSION,
  "tidb_sm3_password",
  "PingCAP",
  "PingkaiDB SM3 authentication over verified TLS",
  {0, 1, 0},
  "LGPL",
  NULL, NULL, NULL, NULL,
  sm3_authenticate,
  NULL  /* No MariaDB self-signed certificate/password-binding contract. */
};
