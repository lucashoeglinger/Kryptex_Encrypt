#include "crypto/shamir.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <stdexcept>

namespace crypto {

std::vector<Shard> ShamirSSS::split(const std::vector<uint8_t>& secret,
                                    uint8_t threshold, uint8_t total_shares) {
  if (threshold == 0 || threshold > total_shares || total_shares > 254) {
    throw std::invalid_argument("Invalid threshold or share count.");
  }

  std::vector<Shard> shards(total_shares);
  for (uint8_t i = 0; i < total_shares; ++i) {
    shards[i].x = i + 1;
    shards[i].y.resize(secret.size());
  }

  std::vector<uint8_t> coeffs(threshold);
  for (size_t byte_idx = 0; byte_idx < secret.size(); ++byte_idx) {
    coeffs[0] = secret[byte_idx];
    if (threshold > 1) {
      if (RAND_bytes(coeffs.data() + 1, threshold - 1) != 1) {
        throw std::runtime_error("CSPRNG failure generating polynomial.");
      }
    }

    for (uint8_t i = 0; i < total_shares; ++i) {
      shards[i].y[byte_idx] = eval_poly(coeffs, shards[i].x);
    }
  }

  OPENSSL_cleanse(coeffs.data(), coeffs.size());
  return shards;
}

std::vector<uint8_t> ShamirSSS::reconstruct(const std::vector<Shard>& shards) {
  if (shards.empty()) {
    throw std::invalid_argument("No shards provided for reconstruction.");
  }

  size_t secret_len = shards[0].y.size();
  std::vector<uint8_t> secret(secret_len, 0);

  for (size_t byte_idx = 0; byte_idx < secret_len; ++byte_idx) {
    uint8_t accum = 0;

    for (size_t i = 0; i < shards.size(); ++i) {
      uint8_t xi = shards[i].x;
      uint8_t yi = shards[i].y[byte_idx];

      uint8_t num = 1;
      uint8_t den = 1;

      for (size_t j = 0; j < shards.size(); ++j) {
        if (i == j) continue;
        uint8_t xj = shards[j].x;
        num = gf_mul(num, xj);
        den = gf_mul(den, xi ^ xj);
      }

      uint8_t lagrange_basis = gf_div(num, den);
      accum ^= gf_mul(yi, lagrange_basis);
    }
    secret[byte_idx] = accum;
  }

  return secret;
}

uint8_t ShamirSSS::gf_mul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (int i = 0; i < 8; ++i) {
    if (b & 1) p ^= a;
    bool hi_bit_set = (a & 0x80);
    a <<= 1;
    if (hi_bit_set) a ^= 0x1B;  // Rijndael reduction polynomial 0x11B
    b >>= 1;
  }
  return p;
}

uint8_t ShamirSSS::gf_pow(uint8_t base, uint8_t exp) {
  uint8_t res = 1;
  while (exp > 0) {
    if (exp & 1) res = gf_mul(res, base);
    base = gf_mul(base, base);
    exp >>= 1;
  }
  return res;
}

uint8_t ShamirSSS::gf_div(uint8_t a, uint8_t b) {
  if (b == 0) throw std::domain_error("Division by zero in GF(256).");
  if (a == 0) return 0;
  return gf_mul(a, gf_pow(b, 254));
}

uint8_t ShamirSSS::eval_poly(const std::vector<uint8_t>& coeffs, uint8_t x) {
  uint8_t res = 0;
  for (int i = static_cast<int>(coeffs.size()) - 1; i >= 0; --i) {
    res = gf_mul(res, x) ^ coeffs[i];
  }
  return res;
}

}  // namespace crypto