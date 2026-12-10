#ifndef NODE_H
#define NODE_H
#include "crypto/shamir.h"

namespace mesh{
    class NetworkNode{
        public:
            explicit NetworkNode(std::string node_id);

            const std::string& id() const { return id_; }
            bool is_compromised() const { return is_compromised_; }
            bool has_shard() const { return has_shard_; }
            const crypto::Shard& shard() const { return shard_; }

            void receive_shard(const crypto::Shard& new_shard);
            void purge_shard();
            void mark_compromised();

        private:
            std::string id_;
            bool is_compromised_ = false;
            bool has_shard_ = false;
            
        crypto::Shard shard_;
    }
}



#endif