#include "vault/vault.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <iostream>
#include <stdexcept>

#include "../crypto/shamir.h"

namespace vault {

DecentralizedVault::DecentralizedVault(mesh::MeshNetwork& network)
    : network_(network) {
  // Automatically bind vault self-rekeying to mesh intrusion events
  network_.on_intrusion([this](const std::string&) {
    this->rekey_and_reencrypt();
  });
}

void DecentralizedVault::initialize() {
  auto mk = rotate_master_key();
  OPENSSL_cleanse(mk.data(), mk.size());
}

std::vector<uint8_t> DecentralizedVault::rotate_master_key() {
  size_t active_count = network_.active_node_count();
  uint8_t threshold = network_.quorum_threshold();

  if (active_count < threshold) {
    throw std::runtime_error("CRITICAL: Not enough healthy nodes to maintain quorum!");
  }

  std::vector<uint8_t> master_key(32);
  if (RAND_bytes(master_key.data(), master_key.size()) != 1) {
    throw std::runtime_error("Failed to generate Master Key.");
  }

  network_.purge_all_shards();
  auto shards = crypto::ShamirSSS::split(master_key, threshold,
                                         static_cast<uint8_t>(active_count));
  network_.distribute_shards(shards);

  return master_key;
}

std::vector<uint8_t> DecentralizedVault::reconstruct_master_key() const {
  auto shards = network_.gather_quorum_shards();
  return crypto::ShamirSSS::reconstruct(shards);
}

void DecentralizedVault::store_data(const std::vector<uint8_t>& plaintext) {
  auto mk = reconstruct_master_key();
  store_with_master_key(plaintext, mk);
  OPENSSL_cleanse(mk.data(), mk.size());
}

void DecentralizedVault::store_with_master_key(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& master_key) {
  std::vector<uint8_t> dek(32);
  if (RAND_bytes(dek.data(), dek.size()) != 1) {
    throw std::runtime_error("Failed to generate DEK.");
  }

  encrypted_payload_ = crypto::AES256GCM::encrypt(dek, plaintext);
  wrapped_dek_ = crypto::AES256GCM::encrypt(master_key, dek);
  has_data_ = true;

  OPENSSL_cleanse(dek.data(), dek.size());
  std::cout << "[VAULT] Payload encrypted with fresh DEK and wrapped under "
               "sharded Master Key.\n";
}

std::vector<uint8_t> DecentralizedVault::read_data() const {
  if (!has_data_) {
    throw std::runtime_error("Vault is empty.");
  }

  auto master_key = reconstruct_master_key();
  auto dek = crypto::AES256GCM::decrypt(master_key, wrapped_dek_);
  auto plaintext = crypto::AES256GCM::decrypt(dek, encrypted_payload_);

  OPENSSL_cleanse(master_key.data(), master_key.size());
  OPENSSL_cleanse(dek.data(), dek.size());
  return plaintext;
}

void DecentralizedVault::rekey_and_reencrypt() {
  std::cout << "[VAULT] Initiating automated self-rekeying sequence...\n";

  std::vector<uint8_t> recovered_plaintext;
  if (has_data_) {
    recovered_plaintext = read_data();
  }

  auto new_master_key = rotate_master_key();

  if (has_data_) {
    store_with_master_key(recovered_plaintext, new_master_key);
    OPENSSL_cleanse(recovered_plaintext.data(), recovered_plaintext.size());
  }

  OPENSSL_cleanse(new_master_key.data(), new_master_key.size());
  std::cout << "[VAULT] Re-encryption and re-sharding complete. Compromised "
               "shards permanently invalidated.\n\n";
}

}  // namespace vault