#ifndef AESGCM_H
#define AESGCM_H
#include <iostream>
#include <vector>

namespace crypto{
    struct CiphertextBlob{
        std::vector<uint8_t> iv; //12 bytes
        std::vector<uint8_t> ciphertext; // Encrypted text
        std::vector<uint8_t> tag;  // 16 bytes
    };

    class AES256GCM{
        public:
            static CiphertextBlob encrypt(const std::vector<uint8_t>& key, 
                                          const std::vector<uint8_t>& plainText);
            static std::vector<uint8_t> decrypt(const std::vector<uint8_t>& key,
                                      const CiphertextBlob& blob);
    };
}



#endif //namespace crypto