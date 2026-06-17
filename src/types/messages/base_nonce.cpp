/**
 * @file base_header.cpp
 * @brief Implementation of common header functionality
 */

#include "base_nonce.hpp"

#include <algorithm>

namespace loramesher {

BaseNonce::BaseNonce(NonceType nonce_type, uint32_t net_seq, AddressType src, 
                    uint16_t padding, uint32_t iv_index)
    : nonce_type_(nonce_type), net_seq_(net_seq), source_(src), iv_index_(iv_index) 
{
    switch(nonce_type) {
    case NonceType::NETWORK:
        padding_ = padding & 0xFF;  // message_type
        break;
    case NonceType::APP:
        padding_ = padding;         // network_id
        break;
    default:
        padding_ = 0;
        break;
    }
}

BaseNonce BaseNonce::CreateNetNonce(
    uint32_t net_seq, AddressType src, MessageType type, uint32_t iv_index)
{
    return BaseNonce(NonceType::NETWORK, net_seq, src, (uint8_t)type, iv_index);
}

BaseNonce BaseNonce::CreateAppNonce(
    uint32_t net_seq, AddressType src, uint16_t network_id, uint32_t iv_index)
{
    return BaseNonce(NonceType::APP, net_seq, src, network_id, iv_index);
}


Result BaseNonce::SetNonce(
    NonceType nonce_type, uint32_t net_seq, AddressType src,
    uint16_t padding, uint32_t iv_index) 
{
    nonce_type_ = nonce_type;
    net_seq_ = net_seq;
    source_ = src;
    iv_index_ = iv_index;
    
    switch(nonce_type) {
    case NonceType::NETWORK:
        padding_ = padding & 0xFF;  // message_type
        break;
    case NonceType::APP:
        padding_ = padding;         // network_id
        break;
    default:
        padding_ = 0;
        break;
    }

    return Result::Success();
}

Result BaseNonce::Serialize(utils::ByteSerializer& serializer) const {
    serializer.WriteUint8(static_cast<uint8_t>(nonce_type_));
    serializer.WriteUint32(net_seq_);
    //serializer.WriteUint16((uint16_t)net_seq_);
    //serializer.WriteUint16((uint16_t)(net_seq_ >> 16));
    serializer.WriteUint16(source_);
    serializer.WriteUint16(padding_);
    serializer.WriteUint32(iv_index_);
    //serializer.WriteUint16((uint16_t)iv_index_);
    //serializer.WriteUint16((uint16_t)(iv_index_ >> 16));

    return Result::Success();
}

std::vector<uint8_t> BaseNonce::Serialize() const {
    std::vector<uint8_t> buffer(Size());
    utils::ByteSerializer serializer(buffer);

    Serialize(serializer);
    return buffer;
}

}  // namespace loramesher
