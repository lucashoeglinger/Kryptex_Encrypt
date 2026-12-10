#include "crypto/aes_gcm.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <stdexcept>

namespace crypto {

CiphertextBlob AES256GCM::encrypt(const std::vector<uint8_t>& key,
                                  const std::vector<uint8_t>& plaintext) {
  if (key.size() != 32) {
    throw std::invalid_argument("AES-256 requires a 32-byte key.");
  }

  CiphertextBlob out;
  out.iv.resize(12);
  out.tag.resize(16);
  out.ciphertext.resize(plaintext.size());

  if (RAND_bytes(out.iv.data(), out.iv.size()) != 1) {
    throw std::runtime_error("Failed to generate random IV.");
  }

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed.");

  int len = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
          1 ||
      EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), out.iv.data()) !=
          1) {
    EVP_CIPHER_CTX_free(ctx);
    throw std::runtime_error("AES-GCM init failed.");
  }

  if (!plaintext.empty()) {
    if (EVP_EncryptUpdate(ctx, out.ciphertext.data(), &len, plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1) {
      EVP_CIPHER_CTX_free(ctx);
      throw std::runtime_error("AES-GCM encrypt update failed.");
    }
  }

  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx, out.ciphertext.data() + len, &final_len) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    throw std::runtime_error("AES-GCM encrypt final failed.");
  }
  out.ciphertext.resize(len + final_len);

  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out.tag.data()) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    throw std::runtime_error("Failed to extract GCM tag.");
  }

  EVP_CIPHER_CTX_free(ctx);
  return out;
}

std::vector<uint8_t> AES256GCM::decrypt(const std::vector<uint8_t>& key,
                                        const CiphertextBlob& blob) {
  if (key.size() != 32) {
    throw std::invalid_argument("AES-256 requires a 32-byte key.");
  }

  std::vector<uint8_t> plaintext(blob.ciphertext.size());
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed.");

  int len = 0;
  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
          1 ||
      EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), blob.iv.data()) !=
          1) {
    EVP_CIPHER_CTX_free(ctx);
    throw std::runtime_error("AES-GCM decrypt init failed.");
  }

  if (!blob.ciphertext.empty()) {
    if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, blob.ciphertext.data(),
                          static_cast<int>(blob.ciphertext.size())) != 1) {
      EVP_CIPHER_CTX_free(ctx);
      throw std::runtime_error("AES-GCM decrypt update failed.");
    }
  }

  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                          const_cast<uint8_t*>(blob.tag.data())) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    throw std::runtime_error("Failed to set GCM tag.");
  }

  int final_len = 0;
  if (EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &final_len) <= 0) {
    EVP_CIPHER_CTX_free(ctx);
    throw std::runtime_error(
        "Decryption failed: Integrity check (GCM tag) invalid!");
  }

  plaintext.resize(len + final_len);
  EVP_CIPHER_CTX_free(ctx);
  return plaintext;
}

}  // namespace crypto