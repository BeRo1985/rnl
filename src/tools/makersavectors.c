/******************************************************************************
 *                            RNL RSA VECTORS                                 *
 ******************************************************************************
 *                                                                            *
 * Builds the RSA signature vectors src/tests/RNLTestRSAVectors.pas holds.    *
 *                                                                            *
 * Runs offline and is not part of the suite: it needs OpenSSL, which RNL     *
 * does not depend on and never will. The output is checked in, so the suite  *
 * stays self contained.                                                      *
 *                                                                            *
 * The keys are derived from fixed seeds rather than generated: each prime is *
 * the first one at or above a number expanded from its seed with SHA-512.    *
 * A rerun therefore produces the same keys and the same PKCS#1 v1.5          *
 * signatures. The PSS signatures are not reproducible, because OpenSSL draws *
 * a fresh salt for every one of them - the same situation as the ECDSA       *
 * nonces in makechainvectors.c, and the same answer: the output is checked   *
 * in rather than generated during the build.                                 *
 *                                                                            *
 * The sizes are chosen for their edges rather than their popularity. 1024    *
 * is what RFC 8448 uses; 2049 is the size at which the PSS encoding is one   *
 * byte shorter than the modulus, which is the case every verifier written    *
 * for multiples of eight gets wrong; 4096 and 8192 are the largest a client  *
 * meets. One 2048 bit key has e = 3.                                         *
 *                                                                            *
 * Besides the honest signatures there are crafted ones, made with the raw    *
 * private operation on an encoding built here by hand: a DigestInfo without  *
 * its NULL parameters, a PSS encoding whose trailer is not 0xbc, one with    *
 * the bit above emBits set, and PSS signatures with a salt of the wrong      *
 * length. A verifier which parses rather than compares accepts the first,    *
 * one which skips step 6 of EMSA-PSS-VERIFY accepts the third, and one which *
 * reads the salt length out of the encoding accepts the last two.            *
 *                                                                            *
 * And two certificates signed by the 2048 bit key itself, with               *
 * sha384WithRSAEncryption and sha512WithRSAEncryption, because every real    *
 * chain in the suite is SHA-256 and a verifier which mixed up the digest     *
 * would pass all of them. A third with sha1WithRSAEncryption, which is how   *
 * old roots in system stores still sign themselves.                          *
 *                                                                            *
 * Build:                                                                     *
 *   cd src/tools && clang -O2 -o makersavectors makersavectors.c -lcrypto    *
 *                                                                            *
 * Run:                                                                       *
 *   ./makersavectors > ../tests/RNLTestRSAVectors.pas                        *
 *                                                                            *
 ******************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#define MESSAGE "RNL RSA signature vector, the same message for every key"

static void fail(const char *aWhat)
{
  fprintf(stderr, "makersavectors: %s\n", aWhat);
  exit(1);
}

static void print_bytes(const char *aName, const unsigned char *aData, int aSize)
{
  int index;
  printf("       %s:array[0..%d] of TRNLUInt8=\r\n        (\r\n", aName, aSize - 1);
  for (index = 0; index < aSize; index++) {
    if ((index % 12) == 0) {
      printf("         ");
    }
    printf("$%02x", aData[index]);
    if (index + 1 < aSize) {
      printf(",");
      if ((index % 12) == 11) {
        printf("\r\n");
      }
    }
  }
  printf("\r\n        );\r\n");
}

/* The first prime at or above a number of aBits bits expanded from aSeed, with its top two bits set
   so that the product of two of them has exactly the sum of their sizes */
static BIGNUM *derive_prime(const char *aSeed, int aBits, unsigned long aExponent)
{
  unsigned char buffer[1024 + 64], block[64], input[256];
  int size, offset, counter;
  BIGNUM *prime, *minus_one, *gcd, *exponent;
  BN_CTX *context;

  size = (aBits + 7) / 8;
  offset = 0;
  counter = 0;
  while (offset < size) {
    int input_size = snprintf((char *)input, sizeof(input), "%s/%d", aSeed, counter++);
    SHA512(input, (size_t)input_size, block);
    memcpy(buffer + offset, block, 64);
    offset += 64;
  }
  prime = BN_bin2bn(buffer, size, NULL);
  minus_one = BN_new();
  gcd = BN_new();
  exponent = BN_new();
  context = BN_CTX_new();
  if (!prime || !minus_one || !gcd || !exponent || !context) {
    fail("BN_new");
  }
  BN_set_word(exponent, aExponent);
  /* Trim to the size, then force the top two bits and the bottom one */
  if (BN_num_bits(prime) > aBits) {
    BN_rshift(prime, prime, BN_num_bits(prime) - aBits);
  }
  BN_set_bit(prime, aBits - 1);
  BN_set_bit(prime, aBits - 2);
  BN_set_bit(prime, 0);
  for (;;) {
    if (BN_check_prime(prime, context, NULL) == 1) {
      BN_copy(minus_one, prime);
      BN_sub_word(minus_one, 1);
      BN_gcd(gcd, minus_one, exponent, context);
      if (BN_is_one(gcd)) {
        break;
      }
    }
    BN_add_word(prime, 2);
  }
  BN_free(minus_one);
  BN_free(gcd);
  BN_free(exponent);
  BN_CTX_free(context);
  return prime;
}

static EVP_PKEY *make_key(const char *aSeed, int aBits, unsigned long aExponent)
{
  char seed[128];
  BIGNUM *p, *q, *n, *e, *d, *p1, *q1, *lambda, *gcd, *dmp1, *dmq1, *iqmp;
  BN_CTX *context;
  OSSL_PARAM_BLD *builder;
  OSSL_PARAM *parameters;
  EVP_PKEY_CTX *key_context;
  EVP_PKEY *key = NULL;

  snprintf(seed, sizeof(seed), "%s/p", aSeed);
  p = derive_prime(seed, aBits / 2, aExponent);
  snprintf(seed, sizeof(seed), "%s/q", aSeed);
  q = derive_prime(seed, aBits - (aBits / 2), aExponent);
  context = BN_CTX_new();
  n = BN_new();
  e = BN_new();
  d = BN_new();
  p1 = BN_new();
  q1 = BN_new();
  lambda = BN_new();
  gcd = BN_new();
  dmp1 = BN_new();
  dmq1 = BN_new();
  iqmp = BN_new();
  BN_mul(n, p, q, context);
  if (BN_num_bits(n) != aBits) {
    fail("modulus size");
  }
  BN_set_word(e, aExponent);
  BN_copy(p1, p);
  BN_sub_word(p1, 1);
  BN_copy(q1, q);
  BN_sub_word(q1, 1);
  BN_gcd(gcd, p1, q1, context);
  BN_mul(lambda, p1, q1, context);
  BN_div(lambda, NULL, lambda, gcd, context);
  if (!BN_mod_inverse(d, e, lambda, context) ||
      !BN_mod(dmp1, d, p1, context) ||
      !BN_mod(dmq1, d, q1, context) ||
      !BN_mod_inverse(iqmp, q, p, context)) {
    fail("private exponent");
  }

  builder = OSSL_PARAM_BLD_new();
  if (!builder ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_D, d) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_FACTOR1, p) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_FACTOR2, q) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_EXPONENT1, dmp1) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_EXPONENT2, dmq1) ||
      !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, iqmp)) {
    fail("OSSL_PARAM_BLD");
  }
  parameters = OSSL_PARAM_BLD_to_param(builder);
  key_context = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
  if (!parameters || !key_context ||
      EVP_PKEY_fromdata_init(key_context) != 1 ||
      EVP_PKEY_fromdata(key_context, &key, EVP_PKEY_KEYPAIR, parameters) != 1) {
    fail("EVP_PKEY_fromdata");
  }
  EVP_PKEY_CTX_free(key_context);
  OSSL_PARAM_free(parameters);
  OSSL_PARAM_BLD_free(builder);
  BN_free(p);
  BN_free(q);
  BN_free(n);
  BN_free(e);
  BN_free(d);
  BN_free(p1);
  BN_free(q1);
  BN_free(lambda);
  BN_free(gcd);
  BN_free(dmp1);
  BN_free(dmq1);
  BN_free(iqmp);
  BN_CTX_free(context);
  return key;
}

static int modulus_bytes(EVP_PKEY *aKey, unsigned char *aOutput)
{
  BIGNUM *n = NULL;
  int size;
  if (!EVP_PKEY_get_bn_param(aKey, OSSL_PKEY_PARAM_RSA_N, &n)) {
    fail("modulus");
  }
  size = BN_num_bytes(n);
  BN_bn2bin(n, aOutput);
  BN_free(n);
  return size;
}

/* Signs MESSAGE the way OpenSSL does it, with the padding asked for */
static size_t sign(EVP_PKEY *aKey, const EVP_MD *aDigest, int aPadding, int aSaltLength,
                   unsigned char *aSignature)
{
  EVP_MD_CTX *context;
  EVP_PKEY_CTX *key_context;
  size_t size = 4096;
  context = EVP_MD_CTX_new();
  if (!context || EVP_DigestSignInit(context, &key_context, aDigest, NULL, aKey) != 1 ||
      EVP_PKEY_CTX_set_rsa_padding(key_context, aPadding) != 1) {
    fail("EVP_DigestSignInit");
  }
  if (aPadding == RSA_PKCS1_PSS_PADDING &&
      EVP_PKEY_CTX_set_rsa_pss_saltlen(key_context, aSaltLength) != 1) {
    fail("salt length");
  }
  if (EVP_DigestSign(context, aSignature, &size, (const unsigned char *)MESSAGE,
                     strlen(MESSAGE)) != 1) {
    fail("EVP_DigestSign");
  }
  EVP_MD_CTX_free(context);
  return size;
}

/* The raw private operation on an encoding built by hand, which is how a signature nobody honest
   would produce is made */
static size_t sign_raw(EVP_PKEY *aKey, const unsigned char *aEncoded, size_t aSize,
                       unsigned char *aSignature)
{
  EVP_PKEY_CTX *key_context;
  size_t size = 4096;
  key_context = EVP_PKEY_CTX_new(aKey, NULL);
  if (!key_context || EVP_PKEY_sign_init(key_context) != 1 ||
      EVP_PKEY_CTX_set_rsa_padding(key_context, RSA_NO_PADDING) != 1 ||
      EVP_PKEY_sign(key_context, aSignature, &size, aEncoded, aSize) != 1) {
    fail("raw private operation");
  }
  EVP_PKEY_CTX_free(key_context);
  return size;
}

/* The raw public operation, to take a signature back to its encoding */
static size_t recover_raw(EVP_PKEY *aKey, const unsigned char *aSignature, size_t aSize,
                          unsigned char *aEncoded)
{
  EVP_PKEY_CTX *key_context;
  size_t size = 4096;
  key_context = EVP_PKEY_CTX_new(aKey, NULL);
  if (!key_context || EVP_PKEY_verify_recover_init(key_context) != 1 ||
      EVP_PKEY_CTX_set_rsa_padding(key_context, RSA_NO_PADDING) != 1 ||
      EVP_PKEY_verify_recover(key_context, aEncoded, &size, aSignature, aSize) != 1) {
    fail("raw public operation");
  }
  EVP_PKEY_CTX_free(key_context);
  return size;
}

static void print_key(const char *aName, EVP_PKEY *aKey, unsigned long aExponent, int aBits)
{
  unsigned char modulus[1024], signature[1024];
  char name[64];
  size_t size;
  int modulus_size;

  modulus_size = modulus_bytes(aKey, modulus);
  printf("       // %d bits, e = %lu\r\n", aBits, aExponent);
  snprintf(name, sizeof(name), "%sModulus", aName);
  print_bytes(name, modulus, modulus_size);
  printf("       %sExponent=TRNLUInt32(%lu);\r\n", aName, aExponent);

  size = sign(aKey, EVP_sha256(), RSA_PKCS1_PADDING, 0, signature);
  snprintf(name, sizeof(name), "%sPKCS1SHA256", aName);
  print_bytes(name, signature, (int)size);
  size = sign(aKey, EVP_sha384(), RSA_PKCS1_PADDING, 0, signature);
  snprintf(name, sizeof(name), "%sPKCS1SHA384", aName);
  print_bytes(name, signature, (int)size);
  size = sign(aKey, EVP_sha512(), RSA_PKCS1_PADDING, 0, signature);
  snprintf(name, sizeof(name), "%sPKCS1SHA512", aName);
  print_bytes(name, signature, (int)size);

  size = sign(aKey, EVP_sha256(), RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_DIGEST, signature);
  snprintf(name, sizeof(name), "%sPSSSHA256", aName);
  print_bytes(name, signature, (int)size);
  size = sign(aKey, EVP_sha384(), RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_DIGEST, signature);
  snprintf(name, sizeof(name), "%sPSSSHA384", aName);
  print_bytes(name, signature, (int)size);
  /* SHA-512 with a salt as long as the digest needs 130 bytes of encoding, which 1024 bits do not
     have */
  if (aBits > 1040) {
    size = sign(aKey, EVP_sha512(), RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_DIGEST, signature);
    snprintf(name, sizeof(name), "%sPSSSHA512", aName);
    print_bytes(name, signature, (int)size);
  }
}

static void print_crafted(EVP_PKEY *aKey)
{
  static const unsigned char DIGEST_INFO_WITHOUT_NULL[] = {
    0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x04, 0x20
  };
  unsigned char modulus[1024], encoded[1024], signature[1024], digest[32];
  int modulus_size, prefix_size, attempts;
  size_t size;

  modulus_size = modulus_bytes(aKey, modulus);
  SHA256((const unsigned char *)MESSAGE, strlen(MESSAGE), digest);

  /* 00 01 ff .. ff 00 DigestInfo-without-NULL hash: what a parser accepts and a comparison does
     not, since RFC 8017 section 9.2 fixes the encoding exactly */
  prefix_size = (int)sizeof(DIGEST_INFO_WITHOUT_NULL);
  encoded[0] = 0x00;
  encoded[1] = 0x01;
  memset(encoded + 2, 0xff, (size_t)(modulus_size - 3 - prefix_size - 32));
  encoded[modulus_size - 1 - prefix_size - 32] = 0x00;
  memcpy(encoded + modulus_size - prefix_size - 32, DIGEST_INFO_WITHOUT_NULL, (size_t)prefix_size);
  memcpy(encoded + modulus_size - 32, digest, 32);
  size = sign_raw(aKey, encoded, (size_t)modulus_size, signature);
  print_bytes("CraftedPKCS1WithoutNull", signature, (int)size);

  /* A genuine PSS signature taken back to its encoding, the trailer changed, and signed again */
  size = sign(aKey, EVP_sha256(), RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_DIGEST, signature);
  recover_raw(aKey, signature, size, encoded);
  encoded[modulus_size - 1] = 0xbb;
  size = sign_raw(aKey, encoded, (size_t)modulus_size, signature);
  print_bytes("CraftedPSSWrongTrailer", signature, (int)size);

  /* The same genuine encoding with the bit above emBits set. Step 9 of EMSA-PSS-VERIFY clears that
     bit after unmasking anyway, so only step 6 - which checks it before - stands between this
     malleated copy and acceptance. It still has to be below the modulus to be signed at all. */
  attempts = 0;
  for (;;) {
    size = sign(aKey, EVP_sha256(), RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_DIGEST, signature);
    recover_raw(aKey, signature, size, encoded);
    encoded[0] |= 0x80;
    /* Whether that is still below the modulus depends on the salt, so draw until it is */
    if (memcmp(encoded, modulus, (size_t)modulus_size) < 0) {
      break;
    }
    if (++attempts > 1000) {
      fail("no encoding with its top bit set came out below the modulus");
    }
  }
  size = sign_raw(aKey, encoded, (size_t)modulus_size, signature);
  print_bytes("CraftedPSSTopBitSet", signature, (int)size);

  /* Honest PSS with a salt which is not as long as the digest. RFC 8446 section 4.2.3 requires it
     to be, and so does a certificate signed with rsaEncryption keys under TLS */
  size = sign(aKey, EVP_sha256(), RSA_PKCS1_PSS_PADDING, 0, signature);
  print_bytes("CraftedPSSNoSalt", signature, (int)size);
  size = sign(aKey, EVP_sha256(), RSA_PKCS1_PSS_PADDING, 20, signature);
  print_bytes("CraftedPSSShortSalt", signature, (int)size);
}

/* A certificate signed by its own key with the digest asked for. Everything in it is fixed, and
   PKCS#1 v1.5 is deterministic, so a rerun produces the same bytes. */
static void print_certificate(const char *aName, EVP_PKEY *aKey, const EVP_MD *aDigest)
{
  X509 *certificate;
  X509_NAME *name;
  ASN1_TIME *not_before, *not_after;
  unsigned char *der = NULL;
  int size;
  certificate = X509_new();
  name = X509_NAME_new();
  not_before = ASN1_TIME_new();
  not_after = ASN1_TIME_new();
  if (!certificate || !name || !not_before || !not_after ||
      !X509_set_version(certificate, 2) ||
      !ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) ||
      !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)aName, -1, -1, 0) ||
      !X509_set_subject_name(certificate, name) ||
      !X509_set_issuer_name(certificate, name) ||
      !ASN1_TIME_set_string(not_before, "20260101000000Z") ||
      !ASN1_TIME_set_string(not_after, "20351231000000Z") ||
      !X509_set1_notBefore(certificate, not_before) ||
      !X509_set1_notAfter(certificate, not_after) ||
      !X509_set_pubkey(certificate, aKey) ||
      !X509_sign(certificate, aKey, aDigest)) {
    fail("certificate");
  }
  size = i2d_X509(certificate, &der);
  if (size <= 0) {
    fail("i2d_X509");
  }
  print_bytes(aName, der, size);
  OPENSSL_free(der);
  ASN1_TIME_free(not_before);
  ASN1_TIME_free(not_after);
  X509_NAME_free(name);
  X509_free(certificate);
}

int main(void)
{
  EVP_PKEY *key1024, *key2048, *key2049, *key2048e3, *key4096, *key8192;

  key1024 = make_key("rnl-rsa-1024", 1024, 65537);
  key2048 = make_key("rnl-rsa-2048", 2048, 65537);
  key2049 = make_key("rnl-rsa-2049", 2049, 65537);
  key2048e3 = make_key("rnl-rsa-2048-e3", 2048, 3);
  key4096 = make_key("rnl-rsa-4096", 4096, 65537);
  key8192 = make_key("rnl-rsa-8192", 8192, 65537);

  printf("(* Generated by src/tools/makersavectors.c - do not edit by hand. *)\r\n");
  printf("unit RNLTestRSAVectors;\r\n");
  printf("{$ifdef fpc}\r\n");
  printf(" {$mode delphi}\r\n");
  printf("{$endif}\r\n");
  printf("{$h+}\r\n");
  printf("\r\n");
  printf("interface\r\n");
  printf("\r\n");
  printf("uses RNL;\r\n");
  printf("\r\n");
  printf("type TRNLTestRSAVectors=record\r\n");
  printf("      public\r\n");
  printf("       const\r\n");
  printf("       Message=TRNLRawByteString('%s');\r\n", MESSAGE);
  print_key("Key1024", key1024, 65537, 1024);
  print_key("Key2048", key2048, 65537, 2048);
  print_key("Key2049", key2049, 65537, 2049);
  print_key("Key2048E3", key2048e3, 3, 2048);
  print_key("Key4096", key4096, 65537, 4096);
  print_key("Key8192", key8192, 65537, 8192);
  printf("       // Signed with Key2048, all of them over Message with SHA-256, none of them valid\r\n");
  print_crafted(key2048);
  printf("       // Signed by Key2048 itself, with the two digests no real chain here uses\r\n");
  print_certificate("CertificateSHA384", key2048, EVP_sha384());
  print_certificate("CertificateSHA512", key2048, EVP_sha512());
  printf("       // And with SHA-1, the way old roots still sign themselves: readable, usable as an anchor,\r\n");
  printf("       // and with a signature of its own which nothing can check\r\n");
  print_certificate("CertificateSHA1", key2048, EVP_sha1());
  printf("     end;\r\n");
  printf("\r\n");
  printf("implementation\r\n");
  printf("\r\n");
  printf("end.\r\n");

  EVP_PKEY_free(key1024);
  EVP_PKEY_free(key2048);
  EVP_PKEY_free(key2049);
  EVP_PKEY_free(key2048e3);
  EVP_PKEY_free(key4096);
  EVP_PKEY_free(key8192);
  return 0;
}
