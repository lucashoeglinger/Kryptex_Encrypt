#ifndef NETWORK_H
#define NETWORK_H

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "mesh/node.hpp"

namespace mesh {

class MeshNetwork {
 public:
  using IntrusionCallback = std::function<void(const std::string&)>;

  MeshNetwork(uint8_t quorum_threshold);

  void register_node(const std::string& node_id);
  void on_intrusion(IntrusionCallback callback);

  void distribute_shards(const std::vector<crypto::Shard>& shards);
  std::vector<crypto::Shard> gather_quorum_shards() const;
  void purge_all_shards();

  void report_intrusion(const std::string& compromised_node_id);

  size_t active_node_count() const;
  uint8_t quorum_threshold() const { return quorum_threshold_; }

 private:
  uint8_t quorum_threshold_;
  std::vector<NetworkNode> nodes_;
  IntrusionCallback intrusion_callback_;
};

}  // namespace mesh

#endif