/**
 * @file data_multicast_header.cpp
 * @brief Implementation of data multicast header functionality
 */

#include "data_multicast_header.hpp"

namespace loramesher {

DataMulticastHeader::DataMulticastHeader(
    AddressType dest, AddressType src, const MessageGroup& group,
    uint8_t payload_size, uint8_t ttl, uint8_t seq_num)
    : BaseHeader(dest, src, MessageType::DATA_MULTICAST,
                 DataMulticastHeader::DataFieldsSize() + payload_size),
      group_config_(group),
      ttl_(ttl),
      seq_num_(seq_num) {}

Result DataMulticastHeader::SetHeader(AddressType dest, AddressType src,
    MessageType type, uint8_t payload_size) {

    if((dest == kMultiCapAddr || 
        (dest >= kGroupAddrBegin && dest <= kGroupAddrEnd) ||
        (dest >= kUnicastAddrBegin && dest <= kUnicastAddrEnd)) &&
        (src >= kUnicastAddrBegin && src <= kUnicastAddrEnd)) {
        return BaseHeader::SetHeader(dest, src, type, payload_size); 
    }
    return Result::Error(LoraMesherErrorCode::kInvalidArgument);
}

Result DataMulticastHeader::SetGroup(
    MessageGroup::eOpt opt, uint8_t count, uint16_t base) {
    group_config_.Set(opt, count, base);
    return Result::Success();
}

Result DataMulticastHeader::Serialize(utils::ByteSerializer& serializer) const {
    // First serialize the base header fields
    Result result = BaseHeader::Serialize(serializer);
    if (!result.IsSuccess()) {
        return result;
    }

    // Then serialize data header specific fields
    serializer.WriteUint16(group_config_.base);
    serializer.WriteUint8(group_config_.config);
    serializer.WriteUint8(ttl_);
    serializer.WriteUint8(seq_num_);

    return Result::Success();
}

std::optional<DataMulticastHeader> DataMulticastHeader::Deserialize(
    utils::ByteDeserializer& deserializer) {

    // First deserialize the base header
    auto base_header = BaseHeader::Deserialize(deserializer);
    if (!base_header) {
        LOG_ERROR("Failed to deserialize base header");
        return std::nullopt;
    }

    // Verify this is a data message
    if (base_header->GetType() != MessageType::DATA_MULTICAST) {
        LOG_ERROR("Wrong message type for data multicast header: %d",
                  static_cast<int>(base_header->GetType()));
        return std::nullopt;
    }

    // Deserialize data header specific fields
    auto base = deserializer.ReadUint16();
    auto config = deserializer.ReadUint8();
    if(!base || !config) {
        LOG_ERROR("Failed to deserialize data multicast header group config");
        return std::nullopt;
    }

    auto ttl = deserializer.ReadUint8();
    if (!ttl) {
        LOG_ERROR("Failed to deserialize data header TTL");
        return std::nullopt;
    }

    auto seq_num = deserializer.ReadUint8();
    if (!seq_num) {
        LOG_ERROR("Failed to deserialize data header seq_num");
        return std::nullopt;
    }

    // Calculate actual payload size (total payload size - data fields size)
    uint8_t actual_payload_size =
        base_header->GetPayloadSize() > DataFieldsSize()
            ? base_header->GetPayloadSize() - DataFieldsSize()
            : 0;

    // Create and return the data header
    DataMulticastHeader header(base_header->GetDestination(), base_header->GetSource(),
        {.base=*base, .config=*config}, actual_payload_size, *ttl, *seq_num);

    return header;
}

}  // namespace loramesher
