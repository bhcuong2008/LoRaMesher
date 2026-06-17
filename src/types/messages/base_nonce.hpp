/**
 * @file base_header.hpp
 * @brief Definition of common header functionality for message types
 */

#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "message_type.hpp"
#include "types/error_codes/result.hpp"
#include "utils/byte_operations.h"
#include "utils/logger.hpp"
#include "base_header.hpp"


namespace loramesher {

enum class NonceType : uint8_t {
    NETWORK = 0x00,
    APP = 0x01,
    DEV = 0x02,
    PROXY = 0x03,
};

/**
 * @brief Base nonce class
 * 
 */
class BaseNonce {
public:
    /**
     * @brief Default constructor
     */
    BaseNonce() = default;

    /**
     * @brief Constructor with all fields
     * 
     * @param dest Destination address
     * @param src Source address
     * @param type Message type
     * @param payload_size Size of the message payload
     */
    BaseNonce(NonceType nonce_type, uint32_t net_seq, AddressType src, 
                uint16_t padding, uint32_t iv_index);

    /**
     * @brief Virtual destructor to support inheritance
     */
    virtual ~BaseNonce() = default;

    static BaseNonce CreateNetNonce(
        uint32_t net_seq, AddressType src, MessageType type, uint32_t iv_index);

    static BaseNonce CreateAppNonce(
        uint32_t net_seq, AddressType src, uint16_t network_id, uint32_t iv_index);

    /**
     * @brief Sets the header fields
     * 
     * @param dest Destination address
     * @param src Source address
     * @param type Message type
     * @param payload_size Size of the message payload
     * @return Result Success if setting the header succeeded, error code otherwise
     */
    Result SetNonce(NonceType nonce_type, uint32_t net_seq, AddressType src, 
        uint16_t padding, uint32_t iv_index);

    void SetNonceType(NonceType nonce_type) { nonce_type_ = nonce_type; }
    void SetNetSeq(uint32_t seq) { net_seq_ = seq; }
    void SetIvIndex(uint32_t iv_index) { iv_index_ = iv_index; }
    void SetSource(AddressType src) { source_ = src; }
    void SetMessageType(MessageType msg_type) { padding_ = (uint8_t)msg_type; }
    void SetNetworkId(uint16_t network_id) { padding_ = network_id; }

    /**
     * @brief Serializes the header to a byte serializer
     * 
     * Base implementation for all header types. Derived classes should
     * call this base method and then add their own serialization.
     * 
     * @param serializer Serializer to write the header to
     * @return Result Success if serialization succeeded, error code otherwise
     */
    virtual Result Serialize(utils::ByteSerializer& serializer) const;

    /**
     * @brief Serializes the header to a byte vector
     * 
     * @return std::vector<uint8_t> Serialized header
     */
    std::vector<uint8_t> Serialize() const;

    /**
     * @brief Deserializes a header from a byte deserializer
     * 
     * @param deserializer Deserializer containing the header data
     * @return std::optional<BaseHeader> Deserialized header if successful,
     *         std::nullopt otherwise
     */
    //static std::optional<BaseHeader> Deserialize(
    //    utils::ByteDeserializer& deserializer);

    /**
     * @brief Calculates the size of the header in bytes
     * 
     * @return size_t Size of the header in bytes
     */
    static constexpr size_t Size() {
        return sizeof(NonceType) +      // NonceType
               sizeof(uint32_t) +       // Net Seq
               sizeof(AddressType) +    // Source
               sizeof(uint16_t) +       // Padding
               sizeof(uint32_t);        // IV Index
    }

    /**
     * @brief Gets the total size of this header type
     * 
     * Virtual method to be overridden by derived header classes.
     * 
     * @return size_t Size of the header in bytes
     */
    virtual size_t GetSize() const { return Size(); }

protected:
    NonceType nonce_type_ = NonceType::NETWORK;
    uint32_t net_seq_ = 0;          // Net Seq from the message
    AddressType source_ = 0;        // Source Address from message
    uint16_t padding_ = 0;          // Message Type or network_id
    uint32_t iv_index_ = 0;         // IV Index
};

}  // namespace loramesher
