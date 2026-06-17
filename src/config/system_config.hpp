// src/config/system_config.hpp
#pragma once

#if defined(ARDUINO) && ARDUINO >= 100
// Arduino implementations
#include <Arduino.h>

#define LORAMESHER_BUILD_ARDUINO
#else
// Native implementation
#include <stdio.h>
#define LORAMESHER_BUILD_NATIVE
#endif

// #define DEBUG  // Uncomment to enable debug functionality

#ifndef LORAMESHER_LOG_LEVEL
#define LORAMESHER_LOG_LEVEL 1  // 0=DEBUG, 1=INFO, 2=WARNING, 3=ERROR, 4=NO_LOG
#endif
//#define LOGGER_DISABLE_COLORS   // Disable color output
#define LOGGER_BUFFER_SIZE 256  // Adjust buffer size for your needs

// cuongbh
#define LORAMESHER_CFG_AES          true
#define LORAMESHER_AES_NONCE_LEN    13
#define LORAMESHER_AES_SYNC_BEACON_EXPERIMENT   false

#if LORAMESHER_CFG_AES
#define LORAMESHER_AES_MIC_LEN      4
#else
#define LORAMESHER_AES_MIC_LEN      0
#endif

#define LORAMESHER_CFG_MULTICAST    true

#define LORAMESHER_PROTO_LRM_TASK_NAME  "lrm_main"  // original 'LoRaMeshMain'
#define LORAMESHER_SUPERFRAME_TASK_NAME "lrm_sframe" // original 'SuperframeUpdate'
#define LORAMESHER_RADIO_TASK_NAME_PRE  "lrm_"

// in ms, by measuring with Osc at SF7, BW 500KHz, from TX to RX (not include ToA)
// For ESP32-C6 160MHz, SPI 1MHz
#define LORAMESHER_SYNC_DRIFT_THRES         8      // in ms, ~ half of guard time min
#define LORAMESHER_SYNC_DELAY_FIXED         1.5    // in ms, based on actual
#define LORAMESHER_SYNC_DELAY_SYMBOL_PCT    0.8    // 0.0 - 1.0, DO NOT CHANGE 80%

#define LORAMESHER_PROTO_GUARD_TIME_MIN     10     // in ms
#define LORAMESHER_PROTO_GUARD_TIME_MAX     500 

