/**
 * @file data_header.hpp
 * @brief Header definition for data messages with next-hop routing
 */

#pragma once

#include "types/messages/base_header.hpp"

#if LORAMESHER_CFG_MULTICAST

namespace loramesher {

constexpr AddressType kUnicastAddrBegin = 0x0001;
constexpr AddressType kUnicastAddrEnd = 0x7FFF;

constexpr AddressType kVirtualAddrBegin = 0x8000;
constexpr AddressType kVirtualAddrEnd = 0xBFFF;

constexpr AddressType kGroupAddrBegin = 0xC000;
constexpr AddressType kGroupAddrEnd = 0xFEFF;

constexpr AddressType kReserveAddrBegin = 0xFF00;
constexpr AddressType kReserveAddrEnd = 0xFFFB;

constexpr AddressType kNotAssignedAddr = 0xFFFC;
constexpr AddressType kMultiGroupAddr = 0xFFFD;
constexpr AddressType kMultiCapAddr = 0xFFFE;
constexpr AddressType kBroadcastAddr = 0xFFFF;

struct RouteGroup {
    static constexpr uint8_t kByteSize = 3; // 2-byte base + 1-byte config
    static constexpr uint8_t kOptBitNum = 3;
    static constexpr uint8_t kOptMask = 0x7;   // 3 lower bits of group_config

    static constexpr uint8_t kCountBitNum = 5;
    static constexpr uint8_t kCountMask = 0x1F;   // 5 higher bits of group_config
    static constexpr uint8_t kCountValueMax = ((uint8_t)1 << kCountBitNum);

    static constexpr uint8_t kBitmapBitNum = 16;   // 16-bit base

    enum class eOpt : uint8_t {
        kNoSub,
        kBaseWithCountAsRange,
        kBaseAsBitmapWithCountOffset,
        kBaseWithCountAsBitmap
    };

    AddressType base = 0;
    union {
        uint8_t config = 0;
        struct {
            uint8_t count     : 5;
            uint8_t opt       : 3;
        };
    };

    void Set(RouteGroup::eOpt new_opt, uint8_t new_count, AddressType new_base) {
        config = (new_count << kOptBitNum) | (uint8_t)new_opt;
        base = new_base;
    }

    RouteGroup::eOpt GetOpt() const { return (RouteGroup::eOpt)(config & kOptMask); }

    uint8_t GetCount() const { return config >> kOptBitNum; }

    void Populate(std::vector<AddressType> &group_list) const {
        AddressType group_addr;

        switch(GetOpt()) {
        case RouteGroup::eOpt::kBaseWithCountAsRange: {
            uint8_t i = 0;        
            group_addr = base;
            do {
                group_addr += i;
                if(group_addr >= kGroupAddrBegin && group_addr <= kGroupAddrEnd) {
                    group_list.push_back(group_addr);
                }
                i++;
            } while(i < GetCount());
            break;
        }

        case RouteGroup::eOpt::kBaseAsBitmapWithCountOffset: {
            if(!base) return;
            AddressType group_base = kGroupAddrBegin + 
                GetCount() * RouteGroup::kBitmapBitNum;

            for(uint8_t i=0; i < RouteGroup::kBitmapBitNum; i++) {
                if(cth::readbit(base, i)) {
                    group_addr = group_base + i;
                    if(group_addr <= kGroupAddrEnd) group_list.push_back(group_addr);
                }
            }
            break;
        }

        case RouteGroup::eOpt::kBaseWithCountAsBitmap: {
            uint8_t count = GetCount(); 
            if(!count || base < kGroupAddrBegin) return;
            for(uint8_t i=0; i < RouteGroup::kCountBitNum; i++) {
                if(cth::readbit(count, i)) {
                    group_addr = base + i;
                    if(group_addr <= kGroupAddrEnd) group_list.push_back(group_addr);
                }
            }
            break;
        }
        }
    }
};

struct MessageGroup {
    static constexpr uint8_t kByteSize = 3; // 2-byte base + 1-byte config
    static constexpr uint8_t kOptBitNum = 3;
    static constexpr uint8_t kOptMask = 0x7;   // 3 lower bits

    static constexpr uint8_t kCountBitNum = 5;
    static constexpr uint8_t kCountMask = 0x1F;   // 5 higher bits
    static constexpr uint8_t kCountValueMax = ((uint8_t)1 << kCountBitNum);

    static constexpr uint8_t kBitmapBitNum = 16;

    enum class eOpt : uint8_t {
        // base: 16-bit bitmap caps, count: 5-bit range, 
        // dest: base addr in range of group address
        kGroupRangeWithCap,
        // base: 16-bit bitmap group, count: unused
        // dest: base addr in range of group address
        kGroupBitmap,
        // base: 16-bit bitmap caps, count: 5-bit range,
        // dest: base addr in range of unicast address 
        kNodeRangeWithCap,
        // base: 16-bit bitmap unicast, count: unused
        // dest: base addr in range of unicast address
        kNodeBitmap,
        // base: 16-bit bitmap caps, count: unused
        // dest: kMultiCapAddr 0xFFFE
        kCapBitmap
    };

    uint16_t base = 0;
    union {
        uint8_t config = 0;
        struct {
            uint8_t count     : 5;
            uint8_t opt       : 3;
        };
    };

    void Set(MessageGroup::eOpt new_opt, uint8_t new_count, uint16_t new_base) {
        config = (new_count << MessageGroup::kOptBitNum) | (uint8_t)new_opt;
        base = new_base;
    }

    MessageGroup::eOpt GetOpt() const { 
        return (MessageGroup::eOpt)(config & MessageGroup::kOptMask); 
    }

    uint8_t GetCount() const { return config >> MessageGroup::kOptBitNum; }

    void Populate(AddressType dest, std::vector<AddressType>& dest_list) const {
        switch(GetOpt()) {
        case MessageGroup::eOpt::kGroupRangeWithCap: {
            // Get all group addresses in range
            uint8_t i = 0;
            do {
                dest += i;
                if(dest >= kGroupAddrBegin && dest <= kGroupAddrEnd) {
                    dest_list.push_back(dest);
                }
                i++;
            } while(i < GetCount());
            break;
        }

        case MessageGroup::eOpt::kGroupBitmap: {
            // Get all group addresses in bitmap
            AddressType d;
            for(uint8_t i=0; i < MessageGroup::kBitmapBitNum; i++) {
                if(cth::readbit(base, i)) {
                    d = dest + i;
                    if(d >= kGroupAddrBegin && d <= kGroupAddrEnd) {
                        dest_list.push_back(d);
                    }
                }
            }
            break;
        }

        case MessageGroup::eOpt::kNodeRangeWithCap: {
            // Get all unicast addresses in range
            uint8_t i = 0;
            do {
                dest += i;
                if(dest >= kUnicastAddrBegin && dest <= kUnicastAddrEnd) {
                    dest_list.push_back(dest);
                }
                i++;
            } while(i < GetCount());
            break;
        }

        case MessageGroup::eOpt::kNodeBitmap: {
            // Get all unicast addresses in bitmap
            AddressType d;
            for(uint8_t i=0; i < MessageGroup::kBitmapBitNum; i++) {
                if(cth::readbit(base, i)) {
                    d = dest + i;
                    if(d >= kUnicastAddrBegin && d <= kUnicastAddrEnd) {
                        dest_list.push_back(d);
                    }
                }
            }
            break;
        }
        }
    }
};

/**
 * @brief Header for DATA_MULTICAST messages with next-hop routing support
 *
 * Extends BaseHeader with a next_hop field for multi-hop routing.
 * The next_hop field indicates the immediate recipient, while the
 * destination in BaseHeader indicates the final destination.
 *
 * Wire format (10 bytes total):
 * - Bytes 0-5: BaseHeader (dest, src, type=0x11, payload_size)
 * - Bytes 6-7: group config (little-endian)
 * - Byte 8:    ttl (time-to-live for loop prevention)
 * - Byte 9:    seq_num (per-source sequence number for de-duplication)
 */
class DataMulticastHeader : public BaseHeader {
public:


    
    /**
     * @brief Default constructor
     */
    DataMulticastHeader() = default;

    /**
     * @brief Constructor with all fields
     *
     * @param dest Group address
     * @param src Source address (original sender)
     * @param config Config for group routing
     * @param payload_size Size of the data payload
     * @param ttl Time-to-live for loop prevention (decremented at each hop)
     * @param seq_num Per-source sequence number for de-duplication
     */
    DataMulticastHeader(AddressType dest, AddressType src, const MessageGroup& group,
        uint8_t payload_size, uint8_t ttl = 0, uint8_t seq_num = 0);

    /**
     * @brief Gets the next hop address for routing
     *
     * @return MessageGroup config for group
     */
    const MessageGroup& GetGroup() const { return group_config_; }

    inline MessageGroup::eOpt GetGroupOpt() const { 
        return group_config_.GetOpt(); 
    }

    inline uint8_t GetGroupCount() const { return group_config_.GetCount(); }

    inline uint16_t GetGroupBitmap() const { return group_config_.base; }

    uint8_t GetTTL() const { return ttl_; }

    uint8_t GetSeqNum() const { return seq_num_; }

    /**
     * @brief Sets the next hop address
     *
     * @param next_hop New next hop address
     * @return Result Success if setting succeeded, error code otherwise
     */
    Result SetGroup(MessageGroup::eOpt opt, uint8_t count, 
        uint16_t base);

    /**
     * @brief Serializes the header to a byte serializer
     *
     * Extends the base header serialization with data header specific fields.
     *
     * @param serializer Serializer to write the header to
     * @return Result Success if serialization succeeded, error code otherwise
     */
    Result Serialize(utils::ByteSerializer& serializer) const override;

    /**
     * @brief Deserializes a data header from a byte deserializer
     *
     * @param deserializer Deserializer containing the header data
     * @return std::optional<DataHeader> Deserialized header if successful,
     *         std::nullopt otherwise
     */
    static std::optional<DataMulticastHeader> Deserialize(
        utils::ByteDeserializer& deserializer);

    /**
     * @brief Calculates the size of the data header specific extension
     *
     * @return size_t Size of the data header fields in bytes (next_hop + ttl + seq_num)
     */
    static constexpr size_t DataFieldsSize() {
        return MessageGroup::kByteSize + sizeof(uint8_t) + sizeof(uint8_t);
    }

    /**
     * @brief Gets the total size of this header type
     *
     * @return size_t Size of the header in bytes (base + data specific fields)
     */
    size_t GetSize() const override {
        return BaseHeader::Size() + DataFieldsSize();
    }

    Result SetHeader(AddressType dest, AddressType src,
        MessageType type, uint8_t payload_size) override; 

private:
    MessageGroup group_config_;
    uint8_t ttl_ = 0;           ///< Time-to-live for loop prevention
    uint8_t seq_num_ = 0;  ///< Per-source sequence number for de-duplication
};

}  // namespace loramesher

#endif // LORAMESHER_CFG_MULTICAST
