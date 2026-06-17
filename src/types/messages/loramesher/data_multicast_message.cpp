/**
 * @file data_message.cpp
 * @brief Implementation of data message functionality
 */

#include "data_multicast_message.hpp"

#include <array>

#include "utils/compat/span.hpp"

namespace loramesher {

DataMulticastMessage::DataMulticastMessage(
    const DataMulticastHeader& header, const std::vector<uint8_t>& payload)
    : header_(header), payload_(payload) {}

std::optional<DataMulticastMessage> DataMulticastMessage::Create(
    AddressType dest, AddressType src, const MessageGroup& group,
    const std::vector<uint8_t>& payload, uint8_t ttl, uint8_t seq_num) {

    // Validate payload size
    uint16_t avail_size = BaseMessage::kMaxPayloadSize - 
        DataMulticastHeader::DataFieldsSize() - BaseHeader::Size() - 
        2 * LORAMESHER_AES_MIC_LEN;

    if(payload.size() > avail_size) {
        LOG_ERROR("Payload too large: %u bytes (max %u)", payload.size(), avail_size);
        return std::nullopt;
    }

    if(!CheckGroup(dest, group)) return std::nullopt;

    // Create the header with the data information
    DataMulticastHeader header(dest, src, group, payload.size(), ttl, seq_num);

    return DataMulticastMessage(header, payload);
}

std::optional<DataMulticastMessage> DataMulticastMessage::CreateForwarded(
    const DataMulticastMessage& original, 
    const MessageGroup& group)
{
    if(original.GetTTL() <= 1 || 
        !CheckGroup(original.GetDestination(), original.GetGroup())) 
        return std::nullopt;

    return DataMulticastMessage::Create(
        original.GetDestination(), original.GetSource(),
        group, original.GetPayload(),
        original.GetTTL() - 1, original.GetSeqNum());
}

std::optional<DataMulticastMessage> DataMulticastMessage::CreateFromSerialized(
    const std::vector<uint8_t>& data) {

    static const size_t kMinHeaderSize =
        DataMulticastHeader::DataFieldsSize() + BaseHeader::Size();

    // Check minimum size requirements for header
    if(data.size() < kMinHeaderSize) {
        LOG_ERROR("Data too small for data message: %u < %u", 
            data.size(), kMinHeaderSize);
        return std::nullopt;
    }

    utils::ByteDeserializer deserializer(data);

    // Deserialize the header
    auto header = DataMulticastHeader::Deserialize(deserializer);
    if (!header) {
        LOG_ERROR("Failed to deserialize data header");
        return std::nullopt;
    }

    if(!CheckGroup(header->GetDestination(), header->GetGroup())) 
        return std::nullopt;

    // Read any payload that might be present
    std::vector<uint8_t> payload;
    if(data.size() > kMinHeaderSize) {
        size_t payload_size = data.size() - kMinHeaderSize;
        payload.resize(payload_size);

        // Copy the remaining data as payload
        std::copy(data.begin() + kMinHeaderSize, data.end(), payload.begin());
    }

    return DataMulticastMessage(*header, payload);
}

std::optional<DataMulticastMessage> DataMulticastMessage::CreateFromBaseMessage(
    const BaseMessage& message) {
    if (message.GetType() != MessageType::DATA_MULTICAST) {
        LOG_ERROR("Invalid message type for DataMessage: %d",
                  static_cast<int>(message.GetType()));
        return std::nullopt;
    }

    auto payload = message.GetPayload();
    if (payload.size() < DataMulticastHeader::DataFieldsSize()) {
        LOG_ERROR("Payload too small for data fields: %u < %u",
                  payload.size(), DataMulticastHeader::DataFieldsSize());
        return std::nullopt;
    }

    utils::ByteDeserializer deserializer(payload);

    auto base = deserializer.ReadUint16();
    auto config = deserializer.ReadUint8();
    auto ttl = deserializer.ReadUint8();
    auto seq_num = deserializer.ReadUint8();

    if (!ttl || !seq_num || !base || !config) {
        LOG_ERROR("Failed to read data message payload fields");
        return std::nullopt;
    }

    if(!CheckGroup(message.GetDestination(), {.base=*base, .config=*config})) 
        return std::nullopt;

    std::vector<uint8_t> user_payload;
    size_t fields_size = DataMulticastHeader::DataFieldsSize();
    if (payload.size() > fields_size) {
        user_payload.assign(payload.begin() + fields_size, payload.end());
    }

    DataMulticastHeader header(message.GetDestination(), message.GetSource(), 
        {.base=*base, .config=*config},
        user_payload.size(), *ttl, *seq_num);

    return DataMulticastMessage(header, user_payload);
}

AddressType DataMulticastMessage::GetDestination() const {
    return header_.GetDestination();
}

AddressType DataMulticastMessage::GetSource() const {
    return header_.GetSource();
}

const MessageGroup& DataMulticastMessage::GetGroup() const {
    return header_.GetGroup();
}

uint8_t DataMulticastMessage::GetTTL() const {
    return header_.GetTTL();
}

uint8_t DataMulticastMessage::GetSeqNum() const {
    return header_.GetSeqNum();
}

const std::vector<uint8_t>& DataMulticastMessage::GetPayload() const {
    return payload_;
}

const DataMulticastHeader& DataMulticastMessage::GetHeader() const {
    return header_;
}

DataMulticastHeader& DataMulticastMessage::GetMutableHeader() {
    return header_;
}

size_t DataMulticastMessage::GetTotalSize() const {
    return header_.GetSize() + payload_.size();
}

Result DataMulticastMessage::SetGroup(
    MessageGroup::eOpt opt, uint8_t count, uint16_t base) {
    return header_.SetGroup(opt, count, base);
}

BaseMessage DataMulticastMessage::ToBaseMessage() const {
    // Calculate payload size (only DATA specific fields + user payload)
    size_t total_payload_size = DataMulticastHeader::DataFieldsSize() + payload_.size();

    std::array<uint8_t, BaseMessage::kMaxPayloadSize> payload_buf{};
    utils::ByteSerializer serializer(payload_buf.data(), total_payload_size);

    // Serialize only the DATA specific fields (not the BaseHeader part)
    auto group = header_.GetGroup();
    serializer.WriteUint16(group.base);
    serializer.WriteUint8(group.config);
    serializer.WriteUint8(header_.GetTTL());
    serializer.WriteUint8(header_.GetSeqNum());

    // Add user payload
    if (!payload_.empty()) {
        serializer.WriteBytes(payload_.data(), payload_.size());
    }

    // Create the base message with the correct type and our payload
    return BaseMessage(
        header_.GetDestination(), header_.GetSource(), MessageType::DATA_MULTICAST,
        std::span<const uint8_t>(payload_buf.data(), serializer.getOffset()));
}

std::optional<std::vector<uint8_t>> DataMulticastMessage::Serialize() const {
    // Create a buffer for the serialized message
    std::vector<uint8_t> serialized(GetTotalSize());
    utils::ByteSerializer serializer(serialized);

    // Serialize the header
    Result result = header_.Serialize(serializer);
    if (!result.IsSuccess()) {
        LOG_ERROR("Failed to serialize data header");
        return std::nullopt;
    }

    // Add user payload
    if (!payload_.empty()) {
        serializer.WriteBytes(payload_.data(), payload_.size());
    }

    return serialized;
}

bool DataMulticastMessage::CheckGroup(
    AddressType dest, const MessageGroup& group) 
{
    switch(group.GetOpt()) {
    case MessageGroup::eOpt::kGroupRangeWithCap:
    case MessageGroup::eOpt::kGroupBitmap:
        if(dest < kGroupAddrBegin || dest > kGroupAddrEnd) return false;
        break;

    case MessageGroup::eOpt::kNodeRangeWithCap:
    case MessageGroup::eOpt::kNodeBitmap:
        if(dest < kUnicastAddrBegin || dest > kUnicastAddrEnd) return false;
        break;

    case MessageGroup::eOpt::kCapBitmap:
        if(dest != kMultiCapAddr) return false;
        break;

    default:
        return false;
    }

    return true;
}

}  // namespace loramesher
