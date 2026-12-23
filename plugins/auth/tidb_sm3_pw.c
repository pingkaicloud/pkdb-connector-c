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
#include <openssl/crypto.h>
#include <openssl/evp.h>

static int sm3_authenticate(MYSQL_PLUGIN_VIO *vio, MYSQL *mysql)
{
  const char *password= mysql->passwd ? mysql->passwd : "";
  size_t password_len= strlen(password);
  unsigned char digest[EVP_MAX_MD_SIZE], *packet;
  unsigned int digest_len= 0;
  const EVP_MD *algorithm;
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

  /* Require the selected crypto module to supply SM3 even for empty input.
     Use checked EVP operations; the legacy ma_hash API has void results. */
  algorithm= EVP_get_digestbyname("SM3");
  if (!algorithm || EVP_Digest(password, password_len, digest, &digest_len,
                               algorithm, NULL) != 1 || digest_len != 32)
  {
    OPENSSL_cleanse(digest, sizeof(digest));
    mysql->methods->set_error(mysql, CR_AUTH_PLUGIN_ERR, "HY000",
                              "SM3 is unavailable in the selected crypto module");
    return CR_ERROR;
  }
  if (password_len)
    rc= vio->write_packet(vio, digest, 32);
  else
    rc= vio->write_packet(vio, (const unsigned char *)"", 1);
  OPENSSL_cleanse(digest, sizeof(digest));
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
