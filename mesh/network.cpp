#include "mesh/network.h"

#include <iostream>
#include <stdexcept>

namespace mesh {

MeshNetwork::MeshNetwork(uint8_t quorum_threshold)
    : quorum_threshold_(quorum_threshold) {}

void MeshNetwork::register_node(const std::string& node_id) {
  nodes_.emplace_back(node_id);
}

void MeshNetwork::on_intrusion(IntrusionCallback callback) {
  intrusion_callback_ = std::move(callback);
}

size_t MeshNetwork::active_node_count() const {
  size_t count = 0;
  for (const auto& node : nodes_) {
    if (!node.is_compromised()) ++count;
  }
  return count;
}

void MeshNetwork::distribute_shards(const std::vector<crypto::Shard>& shards) {
  size_t idx = 0;
  for (auto& node : nodes_) {
    if (!node.is_compromised()) {
      if (idx >= shards.size()) {
        throw std::runtime_error("Mismatch between shard count and active nodes.");
      }
      node.receive_shard(shards[idx++]);
    }
  }
  std::cout << "[MESH] Distributed " << idx << " key shards across healthy nodes "
            << "(Quorum: " << static_cast<int>(quorum_threshold_) << ").\n";
}

std::vector<crypto::Shard> MeshNetwork::gather_quorum_shards() const {
  std::vector<crypto::Shard> gathered;
  for (const auto& node : nodes_) {
    if (!node.is_compromised() && node.has_shard()) {
      gathered.push_back(node.shard());
      if (gathered.size() == quorum_threshold_) break;
    }
  }

  if (gathered.size() < quorum_threshold_) {
    throw std::runtime_error("CRITICAL: Quorum not met! Cannot reconstruct key.");
  }
  return gathered;
}

void MeshNetwork::purge_all_shards() {
  for (auto& node : nodes_) {
    node.purge_shard();
  }
}

void MeshNetwork::report_intrusion(const std::string& compromised_node_id) {
  std::cout << "\n[MESH ALERT] Intrusion detected on node: " << compromised_node_id << "\n";

  bool found = false;
  for (auto& node : nodes_) {
    if (node.id() == compromised_node_id) {
      node.mark_compromised();
      found = true;
      std::cout << "[MESH] Node " << node.id()
                << " quarantined and local shard wiped.\n";
      break;
    }
  }

  if (!found) {
    throw std::invalid_argument("Unknown node ID reported: " + compromised_node_id);
  }

  if (intrusion_callback_) {
    intrusion_callback_(compromised_node_id);
  }
}

}  // namespace mesh