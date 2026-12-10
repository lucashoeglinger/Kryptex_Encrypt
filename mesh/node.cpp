#include "mesh/node.hpp"

#include <openssl/crypto.h>

namespace mesh {

NetworkNode::NetworkNode(std::string node_id) : id_(std::move(node_id)) {}

void NetworkNode::receive_shard(const crypto::Shard& new_shard) {
  if (!is_compromised_) {
    shard_ = new_shard;
    has_shard_ = true;
  }
}

void NetworkNode::purge_shard() {
  if (!shard_.y.empty()) {
    OPENSSL_cleanse(shard_.y.data(), shard_.y.size());
    shard_.y.clear();
  }
  shard_.x = 0;
  has_shard_ = false;
}

void NetworkNode::mark_compromised() {
  is_compromised_ = true;
  purge_shard();
}

}  // namespace mesh