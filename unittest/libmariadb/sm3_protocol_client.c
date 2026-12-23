/* Copyright (C) 2026 PingCAP. SPDX-License-Identifier: GPL-2.0-only */
/* Public test credentials only. Do not print error text or wire packets. */
#include <mysql.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
  MYSQL *mysql;
  const char *password;
  my_bool verify, use_ssl;
  unsigned int timeout= 5, verify_status= 0;
  int connected, success, leaked;

  if (argc != 8 || mysql_library_init(0, NULL, NULL))
    return 2;
  password= !strcmp(argv[6], "empty") ? "" :
            !strcmp(argv[6], "utf8") ? "\xe5\xb9\xb3\xe5\x87\xaf-test-123" : "abc";
  if (!(mysql= mysql_init(NULL)))
  {
    mysql_library_end();
    return 2;
  }
  verify= strcmp(argv[2], "permissive") != 0;
  use_ssl= strcmp(argv[2], "off") != 0;
  if (mysql_options(mysql, MYSQL_OPT_CONNECT_TIMEOUT, &timeout) ||
      mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout) ||
      mysql_options(mysql, MYSQL_OPT_WRITE_TIMEOUT, &timeout) ||
      mysql_options(mysql, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &verify) ||
      mysql_options(mysql, MYSQL_OPT_SSL_ENFORCE, &use_ssl) ||
      mysql_options(mysql, MYSQL_PLUGIN_DIR, argv[4]) ||
      (strcmp(argv[3], "none") && mysql_options(mysql, MYSQL_OPT_SSL_CA, argv[3])) ||
      (strcmp(argv[7], "none") && mysql_options(mysql, MYSQL_DEFAULT_AUTH, argv[7])))
  {
    mysql_close(mysql);
    mysql_library_end();
    return 2;
  }
  connected= mysql_real_connect(mysql, "127.0.0.1", "fixture_user",
                                password, NULL, (unsigned int)atoi(argv[1]),
                                NULL, 0) != NULL;
  success= connected;
  if (connected && !strcmp(argv[5], "change_user"))
    success= !mysql_change_user(mysql, "fixture_user", password, NULL);
  (void)mariadb_get_infov(mysql, MARIADB_TLS_VERIFY_STATUS, &verify_status);
  leaked= (password[0] && strstr(mysql_error(mysql), password)) ||
    strstr(mysql_error(mysql), "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0") ||
    strstr(mysql_error(mysql), "d05c09af79741b63082069bc7e7c1b7615c6236282f757c3ab0bf73ba5ee3697");
  printf("%d %d %u %s %d %d %u\n", connected, success, mysql_errno(mysql),
         mysql_sqlstate(mysql), mysql_get_ssl_cipher(mysql) != NULL, leaked,
         verify_status);
  mysql_close(mysql);
  mysql_library_end();
  return 0;
}
