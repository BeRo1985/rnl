/******************************************************************************
 *                          RNL AES-GCM VECTORS                               *
 ******************************************************************************
 *                                                                            *
 * Builds the AES-GCM vectors src/tests/RNLTestAESGCMVectors.pas holds.       *
 *                                                                            *
 * Runs offline and is not part of the suite: it needs OpenSSL, which RNL     *
 * does not depend on and never will. The output is checked in, so the suite  *
 * stays self contained.                                                      *
 *                                                                            *
 * Why these and not only the published ones: the eight test cases of the GCM *
 * specification, which RNL.pas carries in its self test, meet four lengths   *
 * of plaintext and two of associated data. The places where a GCM goes wrong *
 * are elsewhere - one byte either side of a block, one block either side of  *
 * the four the bitsliced cipher encrypts at once, padding of one byte. So a  *
 * grid of lengths, with the tag of every combination computed by another     *
 * library.                                                                   *
 *                                                                            *
 * The ciphertext is printed once, at the longest length: counter mode makes  *
 * every shorter ciphertext the front of it. Only the tags differ.            *
 *                                                                            *
 * The counter wrap vector is built from single block encryptions of the      *
 * counter blocks spelled out, and deliberately not with EVP_aes_*_ctr:       *
 * OpenSSL's counter mode carries into the nonce when the low word wraps, and *
 * GCM's inc32 does not. That difference is exactly what the vector is for.   *
 *                                                                            *
 * Every input is a fixed function of its position, so a rerun produces the   *
 * same file byte for byte.                                                   *
 *                                                                            *
 * Build:                                                                     *
 *   cd src/tools && clang -O2 -o makeaesgcmvectors makeaesgcmvectors.c \     *
 *                         -lcrypto                                           *
 *                                                                            *
 * Run:                                                                       *
 *   ./makeaesgcmvectors > ../tests/RNLTestAESGCMVectors.pas                  *
 *                                                                            *
 ******************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#define PLAIN_TEXT_SIZE 100
#define ASSOCIATED_DATA_SIZE 37
#define NONCE_SIZE 12
#define TAG_SIZE 16

static const int ASSOCIATED_DATA_LENGTHS[] = { 0, 1, 15, 16, 17, 37 };
static const int PLAIN_TEXT_LENGTHS[] = { 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100 };

#define COUNT_ASSOCIATED_DATA_LENGTHS ((int)(sizeof(ASSOCIATED_DATA_LENGTHS) / sizeof(ASSOCIATED_DATA_LENGTHS[0])))
#define COUNT_PLAIN_TEXT_LENGTHS ((int)(sizeof(PLAIN_TEXT_LENGTHS) / sizeof(PLAIN_TEXT_LENGTHS[0])))

static void fail(const char *aWhat)
{
  fprintf(stderr, "makeaesgcmvectors: %s\n", aWhat);
  exit(1);
}

static void fill(unsigned char *aData, int aSize, int aMultiplier, int aOffset)
{
  int index;
  for (index = 0; index < aSize; index++) {
    aData[index] = (unsigned char)((index * aMultiplier + aOffset) & 0xff);
  }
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

static void print_lengths(const char *aName, const int *aLengths, int aCount)
{
  int index;
  printf("       %s:array[0..%d] of TRNLSizeInt=(", aName, aCount - 1);
  for (index = 0; index < aCount; index++) {
    printf("%s%d", index ? "," : "", aLengths[index]);
  }
  printf(");\r\n");
}

static const EVP_CIPHER *gcm_cipher(int aKeySize)
{
  return aKeySize == 16 ? EVP_aes_128_gcm() : EVP_aes_256_gcm();
}

static void encrypt(int aKeySize, const unsigned char *aKey, const unsigned char *aNonce,
                    const unsigned char *aAssociatedData, int aAssociatedDataSize,
                    const unsigned char *aPlainText, int aPlainTextSize,
                    unsigned char *aCipherText, unsigned char *aTag)
{
  EVP_CIPHER_CTX *context;
  int length;
  context = EVP_CIPHER_CTX_new();
  if (!context ||
      EVP_EncryptInit_ex(context, gcm_cipher(aKeySize), NULL, NULL, NULL) != 1 ||
      EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, NULL) != 1 ||
      EVP_EncryptInit_ex(context, NULL, NULL, aKey, aNonce) != 1) {
    fail("EVP_EncryptInit_ex");
  }
  if (aAssociatedDataSize > 0 &&
      EVP_EncryptUpdate(context, NULL, &length, aAssociatedData, aAssociatedDataSize) != 1) {
    fail("associated data");
  }
  if (aPlainTextSize > 0 &&
      EVP_EncryptUpdate(context, aCipherText, &length, aPlainText, aPlainTextSize) != 1) {
    fail("plaintext");
  }
  if (EVP_EncryptFinal_ex(context, aCipherText + aPlainTextSize, &length) != 1 ||
      EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, aTag) != 1) {
    fail("EVP_EncryptFinal_ex");
  }
  EVP_CIPHER_CTX_free(context);
}

static void encrypt_block(int aKeySize, const unsigned char *aKey, const unsigned char *aInput,
                          unsigned char *aOutput)
{
  EVP_CIPHER_CTX *context;
  int length;
  context = EVP_CIPHER_CTX_new();
  if (!context ||
      EVP_EncryptInit_ex(context, aKeySize == 16 ? EVP_aes_128_ecb() : EVP_aes_256_ecb(),
                         NULL, aKey, NULL) != 1 ||
      EVP_CIPHER_CTX_set_padding(context, 0) != 1 ||
      EVP_EncryptUpdate(context, aOutput, &length, aInput, 16) != 1 ||
      length != 16) {
    fail("ecb");
  }
  EVP_CIPHER_CTX_free(context);
}

static void print_key_size(int aKeySize, const unsigned char *aKey, const unsigned char *aNonce,
                           const unsigned char *aAssociatedData, const unsigned char *aPlainText)
{
  unsigned char cipher_text[PLAIN_TEXT_SIZE + 16];
  unsigned char tags[COUNT_ASSOCIATED_DATA_LENGTHS * COUNT_PLAIN_TEXT_LENGTHS * TAG_SIZE];
  unsigned char wrap_block[16], wrap_key_stream[32];
  char name[64];
  int a, p;

  encrypt(aKeySize, aKey, aNonce, aAssociatedData, ASSOCIATED_DATA_SIZE,
          aPlainText, PLAIN_TEXT_SIZE, cipher_text, tags);
  snprintf(name, sizeof(name), "CipherText%d", aKeySize * 8);
  print_bytes(name, cipher_text, PLAIN_TEXT_SIZE);

  for (a = 0; a < COUNT_ASSOCIATED_DATA_LENGTHS; a++) {
    for (p = 0; p < COUNT_PLAIN_TEXT_LENGTHS; p++) {
      encrypt(aKeySize, aKey, aNonce, aAssociatedData, ASSOCIATED_DATA_LENGTHS[a],
              aPlainText, PLAIN_TEXT_LENGTHS[p], cipher_text,
              tags + ((a * COUNT_PLAIN_TEXT_LENGTHS + p) * TAG_SIZE));
    }
  }
  printf("       // Indexed by (associated data length index*%d+plaintext length index)*%d\r\n",
         COUNT_PLAIN_TEXT_LENGTHS, TAG_SIZE);
  snprintf(name, sizeof(name), "Tags%d", aKeySize * 8);
  print_bytes(name, tags, (int)sizeof(tags));

  /* The two blocks of keystream from a counter of ffffffff onwards: the second has to be the
     nonce with a counter of zero, not the nonce plus one */
  memcpy(wrap_block, aNonce, NONCE_SIZE);
  memset(wrap_block + NONCE_SIZE, 0xff, 4);
  encrypt_block(aKeySize, aKey, wrap_block, wrap_key_stream);
  memset(wrap_block + NONCE_SIZE, 0x00, 4);
  encrypt_block(aKeySize, aKey, wrap_block, wrap_key_stream + 16);
  snprintf(name, sizeof(name), "WrapKeyStream%d", aKeySize * 8);
  print_bytes(name, wrap_key_stream, 32);
}

int main(void)
{
  unsigned char key128[16], key256[32], nonce[NONCE_SIZE];
  unsigned char associated_data[ASSOCIATED_DATA_SIZE], plain_text[PLAIN_TEXT_SIZE];

  fill(key128, sizeof(key128), 29, 7);
  fill(key256, sizeof(key256), 31, 3);
  fill(nonce, sizeof(nonce), 17, 0x40);
  fill(associated_data, sizeof(associated_data), 13, 0x80);
  fill(plain_text, sizeof(plain_text), 7, 1);

  printf("(* Generated by src/tools/makeaesgcmvectors.c - do not edit by hand. *)\r\n");
  printf("unit RNLTestAESGCMVectors;\r\n");
  printf("{$ifdef fpc}\r\n");
  printf(" {$mode delphi}\r\n");
  printf("{$endif}\r\n");
  printf("{$h+}\r\n");
  printf("\r\n");
  printf("interface\r\n");
  printf("\r\n");
  printf("uses RNL;\r\n");
  printf("\r\n");
  printf("type TRNLTestAESGCMVectors=record\r\n");
  printf("      public\r\n");
  printf("       const\r\n");
  print_lengths("AssociatedDataLengths", ASSOCIATED_DATA_LENGTHS, COUNT_ASSOCIATED_DATA_LENGTHS);
  print_lengths("PlainTextLengths", PLAIN_TEXT_LENGTHS, COUNT_PLAIN_TEXT_LENGTHS);
  print_bytes("Key128", key128, sizeof(key128));
  print_bytes("Key256", key256, sizeof(key256));
  print_bytes("Nonce", nonce, sizeof(nonce));
  print_bytes("AssociatedData", associated_data, sizeof(associated_data));
  print_bytes("PlainText", plain_text, sizeof(plain_text));
  print_key_size(16, key128, nonce, associated_data, plain_text);
  print_key_size(32, key256, nonce, associated_data, plain_text);
  printf("     end;\r\n");
  printf("\r\n");
  printf("implementation\r\n");
  printf("\r\n");
  printf("end.\r\n");
  return 0;
}
