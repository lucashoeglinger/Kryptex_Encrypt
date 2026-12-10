#include <iostream>
#include <string>
#include <vector>

#include "mesh/network.h"
#include "vault/vault.h"

int main() {
  try {
    mesh::MeshNetwork mesh(3);

    //generate 4 Mock devices for sharding
    for (int i = 1; i <= 5; ++i) {
      mesh.register_node("Device_" + std::to_string(i));
    }

    vault::DecentralizedVault vault(mesh);
    vault.initialize();

    std::string secret = "TOP SECRET: Zero-trust mesh consensus root key.";
    vault.store_data(std::vector<uint8_t>(secret.begin(), secret.end()));

    auto plain = vault.read_data();
    std::cout << "[APP] Read data: "
              << std::string(plain.begin(), plain.end()) << "\n";

    mesh.report_intrusion("Device_2");

    auto post_rekey_plain = vault.read_data();
    std::cout << "[APP] Post-rekey read: "
              << std::string(post_rekey_plain.begin(), post_rekey_plain.end())
              << "\n";

  } catch (const std::exception& ex) {
    std::cerr << "[FATAL] " << ex.what() << "\n";
    return 1;
  }

  return 0;
}