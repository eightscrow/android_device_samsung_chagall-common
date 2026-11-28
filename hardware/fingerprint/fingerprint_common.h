/*
 * Copyright (C) 2016 The Android Open Source Project
 * Copyright (C) 2016 The CyanogenMod Project
 * Copyright (C) 2016 The Mokee Project
 * Modified for chagalllte.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License"); you
 *  may not use this file except in compliance with the License.  You may
 *  obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 *  implied.  See the License for the specific language governing
 *  permissions and limitations under the License.
 */

#ifndef __FINGERPRINT_COMMON_H_
#define __FINGERPRINT_COMMON_H_

#include <stdbool.h>
#include <stdint.h>

#define SB_LENGTH (0x100000)
#define BUFFER_LENGTH (0x19000)
#define AUTH_TOKEN_LENGTH (0x9c)
#define AUTH_SESSION_TOKEN_LENGTH (0x20)
#define CALIBRATE_DATA_MAX_LENGTH (0x500c)
/*
 * The largest template kept. Templates have their own length; 0x3000 is
 * the buffer the stock HAL gives the trustlet for an updated template.
 */
#define FINGER_DATA_MAX_LENGTH (0x3000)
#define PAYLOAD_MAX_LENGTH (0x24)
#define MAX_NUM_FINGERS (5)

typedef enum worker_state_t {
    STATE_IDLE = 0,
    STATE_ENROLL,
    STATE_SCAN,
    STATE_CANCEL
} worker_state_t;

typedef struct vcs_sensor_t {
    int fd;
    bool init;
    bool signal;
    pthread_cond_t cond;
    pthread_mutex_t lock;
}vcs_sensor_t;

typedef struct finger_t {
    bool exist;
    uint32_t data_len;
    char data[FINGER_DATA_MAX_LENGTH];
    char payload[PAYLOAD_MAX_LENGTH];
}finger_t;

/* The templates of one match call, in the order they were sent. */
typedef struct template_snapshot_t {
    uint32_t gid;
    int count;
    int fid[MAX_NUM_FINGERS];
    uint32_t offset[MAX_NUM_FINGERS];
    uint32_t len[MAX_NUM_FINGERS];
    char payload[MAX_NUM_FINGERS][PAYLOAD_MAX_LENGTH];
} template_snapshot_t;

typedef struct timeout_t {
    uint32_t timeout;
    bool cancelled;
    pthread_t timeout_thread;
    pthread_cond_t cond;
    pthread_mutex_t lock;
}timeout_t;

#endif //__FINGERPRINT_COMMON_H_
