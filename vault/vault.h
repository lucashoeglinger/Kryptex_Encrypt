#ifndef VAULT_H
#define VAULT_H

#include <cstdint>
#include <string>
#include <vector>

#include "crypto/aes_gcm.h"
#include "mesh/network.h"

namespace vault {

class DecentralizedVault {
 public:
  explicit DecentralizedVault(mesh::MeshNetwork& network);

  void initialize();
  void store_data(const std::vector<uint8_t>& plaintext);
  std::vector<uint8_t> read_data() const;
  void rekey_and_reencrypt();

 private:
  mesh::MeshNetwork& network_;
  bool has_data_ = false;
  crypto::CiphertextBlob encrypted_payload_;
  crypto::CiphertextBlob wrapped_dek_;

  std::vector<uint8_t> rotate_master_key();
  std::vector<uint8_t> reconstruct_master_key() const;
  void store_with_master_key(const std::vector<uint8_t>& plaintext,
                             const std::vector<uint8_t>& master_key);
};

}  // namespace vault

#endif