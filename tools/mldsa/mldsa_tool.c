/*
 * Copyright (c) The Sovereignty integration authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 *
 * Binary is compiled for exactly one FIPS 204 parameter set. The dispatcher
 * identifies the compiled set through --info and never downgrades after an
 * operation has started.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "mldsa_native.h"

#ifndef SOV_EXPECTED_PARAMETER_SET
#error SOV_EXPECTED_PARAMETER_SET must be supplied by build.sh
#endif
#if !defined(MLD_CONFIG_PARAMETER_SET)
#error MLD_CONFIG_PARAMETER_SET must be explicitly configured
#endif
#if MLD_CONFIG_PARAMETER_SET != SOV_EXPECTED_PARAMETER_SET
#error MLD_CONFIG_PARAMETER_SET does not match SOV_EXPECTED_PARAMETER_SET
#endif
#if MLD_CONFIG_PARAMETER_SET != 44 && MLD_CONFIG_PARAMETER_SET != 65 && MLD_CONFIG_PARAMETER_SET != 87
#error Only ML-DSA-44, ML-DSA-65, and ML-DSA-87 are supported
#endif

#define PK_BYTES MLDSA_PUBLICKEYBYTES(MLD_CONFIG_PARAMETER_SET)
#define SK_BYTES MLDSA_SECRETKEYBYTES(MLD_CONFIG_PARAMETER_SET)
#define SIG_BYTES MLDSA_BYTES(MLD_CONFIG_PARAMETER_SET)
#define MAX_MSG (1024u * 1024u)

int randombytes(uint8_t *out, size_t outlen)
{
  size_t done = 0;
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) return -1;
  while (done < outlen) {
    ssize_t n = read(fd, out + done, outlen - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      (void)close(fd);
      return -1;
    }
    done += (size_t)n;
  }
  if (close(fd) != 0) return -1;
  return 0;
}

static void wipe(void *ptr, size_t len)
{
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (len-- != 0u) *p++ = 0;
}

static int write_all(int fd, const uint8_t *data, size_t len)
{
  size_t done = 0;
  while (done < len) {
    ssize_t n = write(fd, data + done, len - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    done += (size_t)n;
  }
  return 0;
}

static int write_new(const char *path, const uint8_t *data, size_t len,
                     mode_t mode)
{
  int flags = O_WRONLY | O_CREAT | O_EXCL;
  int fd;
  int result = -1;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  fd = open(path, flags, mode);
  if (fd < 0) {
    fprintf(stderr, "cannot create %s: %s\n", path, strerror(errno));
    return -1;
  }
  if (fchmod(fd, mode) == 0 && write_all(fd, data, len) == 0 &&
      fsync(fd) == 0) {
    result = 0;
  }
  if (close(fd) != 0) result = -1;
  if (result != 0) {
    int saved = errno;
    (void)unlink(path);
    errno = saved;
    fprintf(stderr, "cannot durably write %s: %s\n", path, strerror(errno));
  }
  return result;
}

static int read_exact(const char *path, uint8_t *buf, size_t want,
                      int secret)
{
  int flags = O_RDONLY;
  int fd;
  size_t done = 0;
  struct stat st;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  fd = open(path, flags);
  if (fd < 0) {
    fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
    return -1;
  }
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      (uintmax_t)st.st_size != (uintmax_t)want ||
      (secret && (st.st_uid != getuid() || (st.st_mode & 077u) != 0u))) {
    fprintf(stderr, "%s has invalid type, ownership, permissions, or size\n", path);
    (void)close(fd);
    return -1;
  }
  while (done < want) {
    ssize_t n = read(fd, buf + done, want - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      (void)close(fd);
      return -1;
    }
    done += (size_t)n;
  }
  if (close(fd) != 0) return -1;
  return 0;
}

static uint8_t *read_stdin(size_t *length)
{
  size_t capacity = 4096u;
  size_t used = 0u;
  uint8_t *buffer = (uint8_t *)malloc(capacity);
  if (buffer == NULL) return NULL;
  for (;;) {
    ssize_t n;
    if (used == capacity) {
      size_t next;
      uint8_t *larger;
      if (capacity >= MAX_MSG + 1u) {
        wipe(buffer, used);
        free(buffer);
        fprintf(stderr, "message exceeds %u bytes\n", MAX_MSG);
        return NULL;
      }
      next = capacity > (MAX_MSG + 1u) / 2u ? MAX_MSG + 1u : capacity * 2u;
      larger = (uint8_t *)realloc(buffer, next);
      if (larger == NULL) {
        wipe(buffer, used);
        free(buffer);
        return NULL;
      }
      buffer = larger;
      capacity = next;
    }
    n = read(STDIN_FILENO, buffer + used, capacity - used);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      wipe(buffer, used);
      free(buffer);
      return NULL;
    }
    if (n == 0) break;
    used += (size_t)n;
    if (used > MAX_MSG) {
      wipe(buffer, used);
      free(buffer);
      fprintf(stderr, "message exceeds %u bytes\n", MAX_MSG);
      return NULL;
    }
  }
  *length = used;
  return buffer;
}

static int valid_context(const char *context)
{
  return context != NULL && strlen(context) <= 255u;
}

static int keygen(const char *pk_path, const char *sk_path)
{
  static uint8_t pk[PK_BYTES];
  static uint8_t sk[SK_BYTES];
  int result = 3;
  if (mldsa_keypair(pk, sk) != 0) {
    fprintf(stderr, "ML-DSA-%u key generation failed\n",
            (unsigned int)MLD_CONFIG_PARAMETER_SET);
  } else if (write_new(pk_path, pk, PK_BYTES, 0644) != 0) {
    result = 2;
  } else if (write_new(sk_path, sk, SK_BYTES, 0600) != 0) {
    (void)unlink(pk_path);
    result = 2;
  } else {
    result = 0;
  }
  wipe(sk, sizeof sk);
  wipe(pk, sizeof pk);
  return result;
}

static int sign_message(const char *sk_path, const char *context)
{
  static uint8_t sk[SK_BYTES];
  static uint8_t signature[SIG_BYTES];
  uint8_t *message = NULL;
  size_t message_len = 0u;
  int result = 3;
  if (!valid_context(context) || read_exact(sk_path, sk, SK_BYTES, 1) != 0)
    return 2;
  message = read_stdin(&message_len);
  if (message == NULL) {
    wipe(sk, sizeof sk);
    return 2;
  }
  if (mldsa_signature(signature, message, message_len,
                      (const uint8_t *)context, strlen(context), sk) != 0) {
    fprintf(stderr, "ML-DSA-%u signing failed\n",
            (unsigned int)MLD_CONFIG_PARAMETER_SET);
  } else if (write_all(STDOUT_FILENO, signature, SIG_BYTES) != 0) {
    result = 2;
  } else {
    result = 0;
  }
  wipe(sk, sizeof sk);
  wipe(signature, sizeof signature);
  wipe(message, message_len);
  free(message);
  return result;
}

static int verify_message(const char *pk_path, const char *sig_path,
                          const char *context)
{
  static uint8_t pk[PK_BYTES];
  static uint8_t signature[SIG_BYTES];
  uint8_t *message = NULL;
  size_t message_len = 0u;
  int valid;
  if (!valid_context(context) ||
      read_exact(pk_path, pk, PK_BYTES, 0) != 0 ||
      read_exact(sig_path, signature, SIG_BYTES, 0) != 0)
    return 2;
  message = read_stdin(&message_len);
  if (message == NULL) return 2;
  valid = mldsa_verify(signature, message, message_len,
                       (const uint8_t *)context, strlen(context), pk);
  wipe(message, message_len);
  free(message);
  wipe(signature, sizeof signature);
  wipe(pk, sizeof pk);
  return valid == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "--info") == 0) {
    printf("algorithm=ML-DSA-%u\n", (unsigned int)MLD_CONFIG_PARAMETER_SET);
    printf("parameter_set=%u\n", (unsigned int)MLD_CONFIG_PARAMETER_SET);
    printf("standard=FIPS204\n");
    printf("public_key_bytes=%u\n", (unsigned int)PK_BYTES);
    printf("secret_key_bytes=%u\n", (unsigned int)SK_BYTES);
    printf("signature_bytes=%u\n", (unsigned int)SIG_BYTES);
    return 0;
  }
  if (argc == 4 && strcmp(argv[1], "keygen") == 0)
    return keygen(argv[2], argv[3]);
  if (argc == 4 && strcmp(argv[1], "sign") == 0)
    return sign_message(argv[2], argv[3]);
  if (argc == 5 && strcmp(argv[1], "verify") == 0)
    return verify_message(argv[2], argv[3], argv[4]);
  fprintf(stderr,
          "usage:\n"
          "  mldsaNN_tool --info\n"
          "  mldsaNN_tool keygen <pk_out> <sk_out>\n"
          "  mldsaNN_tool sign <sk_in> <ctx> (message on stdin)\n"
          "  mldsaNN_tool verify <pk_in> <sig_in> <ctx> (message on stdin)\n");
  return 2;
}
