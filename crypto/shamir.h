#ifndef SHAMIR_H
#define SHAMIR_H

#include <cstdint>
#include <vector>

namespace crypto {

struct Shard {
  uint8_t x = 0;  // Non-zero share index (1..255)
  std::vector<uint8_t> y;
};

class ShamirSSS {
 public:
  static std::vector<Shard> split(const std::vector<uint8_t>& secret,
                                  uint8_t threshold, uint8_t total_shares);

  static std::vector<uint8_t> reconstruct(const std::vector<Shard>& shards);

 private:
  static uint8_t gf_mul(uint8_t a, uint8_t b);
  static uint8_t gf_pow(uint8_t base, uint8_t exp);
  static uint8_t gf_div(uint8_t a, uint8_t b);
  static uint8_t eval_poly(const std::vector<uint8_t>& coeffs, uint8_t x);
};

}  // namespace crypto

#endif