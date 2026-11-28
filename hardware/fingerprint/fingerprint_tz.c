/*
 * Copyright (C) 2016 The Android Open Source Project
 * Copyright (C) 2016 The CyanogenMod Project
 * Copyright (C) 2016 The Mokee Project
 * Modifications copyright (C) 2026 eightscrow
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

#define LOG_TAG "Fingerprint_tz"
#define LOG_NDEBUG 1

#include <errno.h>
#include <string.h>
#include <stdint.h>

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include <cutils/log.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

#include "fingerprint_tz.h"
#include "fp_k3gxx.h"
#include "ion/ion.h"

extern vcs_sensor_t sensor;
trust_zone_t tz;

static void vcs_init_cleanup(bool device, bool dr_session, bool ta_session);

worker_state_t get_tz_state() {
    worker_state_t state;

    pthread_mutex_lock(&tz.lock);
    state = tz.state;
    pthread_mutex_unlock(&tz.lock);

    return state;
}

void set_tz_state(worker_state_t state) {
    pthread_mutex_lock(&tz.lock);
    tz.state = state;
    pthread_mutex_unlock(&tz.lock);
}

/*
 * Sends the command in the TCI to the trustlet and waits for its answer.
 * A trustlet that does not answer must not hang the HAL: on a failure the
 * return code is set so that every caller's check fails.
 */
int tz_transact() {
    mcResult_t ret = mcNotify(&tz.ta_session);
    if (ret == MC_DRV_OK) {
        ret = mcWaitNotification(&tz.ta_session, TZ_TIMEOUT_MS);
    }
    if (ret != MC_DRV_OK) {
        ALOGE("Trustlet command 0x%x failed: 0x%x", tz.fp_wsm->cmd, ret);
        tz.fp_wsm->return_cmd = 0;
        tz.fp_wsm->return_code = 0xffffffff;
        return -1;
    }
    return 0;
}

/* Copies the calibration data the trustlet returned, if its length fits. */
static int store_calibrate_data() {
    uint32_t len = ((uint32_t*)tz.g_addrs.output_buf)[1];
    if (len > CALIBRATE_DATA_MAX_LENGTH - 0xf) {
        ALOGE("Calibration data too long: %u", len);
        tz.calibrate_len = 0;
        return -1;
    }
    tz.calibrate_len = len + 0xf;
    memcpy(&tz.calibrate_data, tz.g_addrs.output_buf, tz.calibrate_len);
    return 0;
}

/*
 * cmd: vendorUpdateCalData
 */
int vcs_update_cal_data() {
    tz.fp_wsm->cmd = vfmVendorDefinedOperation;
    tz.fp_wsm->vendor_cmd = vendorUpdateCalData;
    tz.fp_wsm->input.addr = 0;
    tz.fp_wsm->input.len = 0;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    tz.fp_wsm->output.len = CALIBRATE_DATA_MAX_LENGTH;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmVendorDefinedOperationRsp)) {
        ALOGE("Update Cal Data error");
        return -1;
    }

    if (store_calibrate_data()) {
        return -1;
    }
    return 0;
}

/*
 * cmd: vfmDeviceCalibrate
 * With cached data the trustlet restores that calibration; without it the
 * trustlet calibrates the sensor afresh and the result is cached.
 */
static int vcs_device_calibrate() {
    tz.fp_wsm->cmd = vfmDeviceCalibrate;
    tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    memset(tz.g_addrs.input_buf, 0, 0x10);
    tz.g_addrs.input_buf[0] = 0xc0;
    tz.g_addrs.input_buf[1] = 0x12;
    tz.fp_wsm->output.len = CALIBRATE_DATA_MAX_LENGTH;
    if (tz.calibrate_len) {
        tz.fp_wsm->input.len = tz.calibrate_len;
        memcpy(&tz.g_addrs.input_buf[4], &tz.calibrate_data, tz.calibrate_len);
    } else {
        tz.fp_wsm->input.len = 0x10;
    }
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmDeviceCalibrateRsp)) {
        ALOGE("send vfmDeviceCalibrate failed, TA result=%d", tz.fp_wsm->return_code);
        return -1;
    }
    if (tz.calibrate_len == 0 && store_calibrate_data()) {
        return -1;
    }
    return 0;
}

/*
 * Releases and takes back the secure SPI clock around a calibration, as
 * the stock HAL does. The clock is set even when the release failed.
 */
static int sensor_spi_restart() {
    int clock = SENSOR_SPI_CLOCK;
    int ret = 0;

    if (ioctl(sensor.fd, VFSSPI_IOCTL_RESET_SPI_CONFIGURATION) < 0 ||
        ioctl(sensor.fd, VFSSPI_IOCTL_DISABLE_SPI_CLOCK) < 0) {
        ALOGE("Releasing the sensor SPI clock failed: %d", errno);
        ret = -1;
    }
    if (ioctl(sensor.fd, VFSSPI_IOCTL_SET_SPI_CONFIGURATION) < 0 ||
        ioctl(sensor.fd, VFSSPI_IOCTL_SET_CLK, &clock) < 0) {
        ALOGE("Setting the sensor SPI clock failed: %d", errno);
        ret = -1;
    }
    return ret;
}

/* The first word of the cached calibration holds the trustlet's flags. */
static uint32_t calibration_flags() {
    uint32_t flags = 0;

    if (tz.calibrate_flags_valid && tz.calibrate_len >= (int)sizeof(flags)) {
        memcpy(&flags, tz.calibrate_data, sizeof(flags));
    }
    return flags;
}

/*
 * A processed capture with a nonzero status needs a new calibration when
 * the trustlet flagged its calibration (bit 0 of the first word
 * vendorUpdateCalData returns) or the status asks for it. The finger has
 * left the sensor at this point. Flags left from an earlier capture are
 * not used.
 */
static bool capture_needs_calibration(uint32_t status) {
    return status != 0 &&
           ((calibration_flags() & CALIBRATION_FLAG_RENEW) ||
            (status & CAPTURE_STATUS_RECALIBRATE));
}

/* Any failure ends the capture; vcs_init() calibrates afresh while nothing is cached. */
static int vcs_recalibrate() {
    int ret;

    tz.calibrate_len = 0;
    tz.calibrate_flags_valid = false;
    if (sensor_spi_restart()) {
        ALOGE("Recalibrating the sensor failed");
        return -1;
    }
    ret = vcs_device_calibrate();
    if (sensor_spi_restart()) {
        ret = -1;
    }
    if (ret) {
        ALOGE("Recalibrating the sensor failed");
        return -1;
    }
    ALOGI("Recalibrated the sensor");
    return 0;
}

int vcs_check_state() {
    if (get_tz_state() == STATE_IDLE)
        return 1;
    if (get_tz_state() == STATE_CANCEL) {
        // The worker returns to idle itself once the TA is closed.
        if (!tz.capture_aborted) {
            tz.fp_wsm->cmd = vfmCaptureAbort;
            tz_transact();
            tz.capture_aborted = true;
        }
        return 1;
    }
    return 0;
}

/*
 * cmd: 1.vfmCaptureStart
 *      2.vfmCaptureReadData * N
 *      3.vfmCaptureProcessData
 */
int vcs_start_capture(void *vdev, time_t t) {
    int read_errors = 0;
    uint32_t words[3];
    bool recalibrate;

    tz.fp_wsm->cmd = vfmCaptureStart;
    tz.fp_wsm->input.len = 0x1c;
    tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
    memset(tz.g_addrs.input_buf, 0, 0x1c);
    tz.g_addrs.input_buf[16] = 0x1;
    if (t) {
        *(time_t*)(&tz.g_addrs.input_buf[20]) = t;
    }
    tz.g_addrs.input_buf[24] = 0xc0;
    tz.g_addrs.input_buf[25] = 0x12;
    tz_transact();
    if ((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmCaptureStartRsp)) {
        ALOGE("Send vfmCaptureStart error");
        return -EIO;
    }

    tz.calibrate_flags_valid = vcs_update_cal_data() == 0;
    pthread_mutex_lock(&sensor.lock);
    sensor_capture_start();
    pthread_mutex_unlock(&sensor.lock);

    pthread_mutex_lock(&sensor.lock);
    while ((!vcs_check_state()) && !sensor.signal) {
        pthread_cond_wait(&sensor.cond, &sensor.lock);
    }
    pthread_mutex_unlock(&sensor.lock);
    if (vcs_check_state()) {
        return -ECANCELED;
    }
    pthread_mutex_lock(&sensor.lock);
    if (sensor.signal == true) {
        sensor.signal = false;
    }
    pthread_mutex_unlock(&sensor.lock);

    while(1) {
        if (vcs_check_state()) {
            return -ECANCELED;
        }
        tz.fp_wsm->cmd = vfmCaptureReadData;
        tz.fp_wsm->unk_8000 = 0x8000;
        tz.fp_wsm->output.len = 0xc;
        tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
        if (tz_transact()) {
            return -EIO;
        }
        if ((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmCaptureReadDataRsp)) {
            ALOGE("Send vfmCaptureReadData error");
            if (++read_errors >= CAPTURE_READ_MAX_ERRORS) {
                return -EIO;
            }
            continue;
        }
        if (tz.g_addrs.output_buf[0] == 2) {
            ALOGV("User's finger removed from sensor");
            break;
        }
    }
    tz.fp_wsm->cmd = vfmCaptureProcessData;
    tz.fp_wsm->input.len = 0x1c;
    tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
    memset(tz.g_addrs.input_buf, 0, 0x1c);
    tz.g_addrs.input_buf[16] = 0x1;
    *(time_t*)(&tz.g_addrs.input_buf[20]) = time(NULL);
    tz.g_addrs.input_buf[24] = 0xc0;
    tz.g_addrs.input_buf[25] = 0x12;
    tz.fp_wsm->output.len = 0xc;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    memset(tz.g_addrs.output_buf, 0, sizeof(words));
    tz_transact();
    if (tz.fp_wsm->return_cmd != vfmCaptureProcessDataRsp) {
        ALOGE("Send vfmCaptureProcessData error");
        return -EIO;
    }
    // Words 0 and 1 describe the processed image, word 2 is its status.
    memset(words, 0, sizeof(words));
    if (tz.fp_wsm->output.len >= sizeof(words)) {
        memcpy(words, tz.g_addrs.output_buf, sizeof(words));
    }
    recalibrate = tz.fp_wsm->return_code == 0 && capture_needs_calibration(words[2]);
    if (tz.fp_wsm->return_code != 0) {
        ALOGE("resp->result=%d",tz.fp_wsm->return_code);
        send_acquired_notice(vdev, tz.fp_wsm->return_code);
        return vcs_start_capture(vdev, time(NULL));
    }
    tz.capture_status = words[2];
    if (recalibrate) {
        if (vcs_recalibrate()) {
            return -EIO;
        }
        // Honour a cancel that arrived during the calibration.
        if (vcs_check_state()) {
            return -ECANCELED;
        }
    }
    return 0;
}

/* Whether the next match of group gid uses the retry mode. */
static bool vcs_match_retry(uint32_t gid) {
    bool retry;

    pthread_mutex_lock(&tz.lock);
    if (tz.match_gid != gid) {
        tz.match_gid = gid;
        tz.match_failures = 0;
        tz.match_successes = 0;
    }
    retry = tz.match_failures > MATCH_RETRY_FAILURES;
    pthread_mutex_unlock(&tz.lock);
    return retry;
}

/*
 * Counts a whole identification of group gid. A rejection counts towards
 * the retry mode and ends a run of accepted ones. An accepted one outside
 * the retry mode clears the rejections; in the retry mode only a run of
 * accepted ones does.
 */
static void vcs_count_match(uint32_t gid, bool retry, bool matched) {
    pthread_mutex_lock(&tz.lock);
    if (tz.match_gid != gid) {
        pthread_mutex_unlock(&tz.lock);
        return;
    }
    if (!matched) {
        if (tz.match_failures < UINT32_MAX) {
            tz.match_failures++;
        }
        tz.match_successes = 0;
    } else {
        if (tz.match_successes < UINT32_MAX) {
            tz.match_successes++;
        }
        if (!retry || tz.match_successes > MATCH_RETRY_SUCCESSES) {
            tz.match_failures = 0;
        }
        tz.match_short_reports = 0;
    }
    pthread_mutex_unlock(&tz.lock);
}

/*
 * Whether a rejected image the trustlet marked too short is reported as too
 * fast instead of rejected. A run of such reports is limited, so repeated
 * short swipes still reach the lockout.
 */
static bool vcs_report_short(uint32_t status) {
    bool report = false;

    if (!(status & CAPTURE_STATUS_TOO_SHORT)) {
        return false;
    }
    pthread_mutex_lock(&tz.lock);
    if (tz.match_short_reports < MATCH_SHORT_REPORTS_MAX) {
        tz.match_short_reports++;
        report = true;
    } else {
        tz.match_short_reports = 0;
    }
    pthread_mutex_unlock(&tz.lock);
    return report;
}

/*
 * The trustlet reads a template's header and embedded lengths before it
 * checks them against the bytes it was given, and one bad candidate fails
 * the whole match. A template starts with the bytes 2, 1, 1, 1, holds the
 * sealed length S at offset 9 and the sealed part at 13, and ends with one
 * record of length 4 and type 2 with a 4-byte value. Returns that
 * template's length, S + 21, or 0 when data of len bytes does not start
 * with such a template.
 */
uint32_t template_length(const uint8_t *data, uint32_t len) {
    uint32_t sealed;
    uint16_t record[2];

    if (len < TEMPLATE_FRAME_LENGTH ||
        data[0] != 2 || data[1] != 1 || data[2] != 1 || data[3] != 1) {
        return 0;
    }
    memcpy(&sealed, &data[9], sizeof(sealed));
    if (sealed == 0 || sealed > len - TEMPLATE_FRAME_LENGTH) {
        return 0;
    }
    memcpy(record, &data[13 + sealed], sizeof(record));
    if (record[0] != 4 || record[1] != 2) {
        return 0;
    }
    return sealed + TEMPLATE_FRAME_LENGTH;
}

/*
 * cmd: 1.vendorUnknown0
 *      2.vcs_start_capture
 *      3.vfmMatchImageToTemplates
 *      4.vfmPayloadRelease
 */

void* vcs_authenticate(void* vdev) {
    int ret = 0;
    int fingerindex = 0;
    uint32_t index = 0;
    template_snapshot_t snap;
    bool retry = false;

    tz.fp_wsm->cmd = vfmVendorDefinedOperation;
    tz.fp_wsm->vendor_cmd = vendorUnknown0;
    tz.fp_wsm->input.addr = 0;
    tz.fp_wsm->input.len = 0;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    tz.fp_wsm->output.len = 0x4;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmVendorDefinedOperationRsp)) {
        ALOGE("%s:Send vendor unknown 0 cmd error", __FUNCTION__);
    }

    while (get_tz_state() == STATE_SCAN) {
        ret = vcs_start_capture(vdev, 0);
        if (ret == -EIO)
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        if (ret)
            goto out;
        if (tz.capture_status & CAPTURE_STATUS_UNUSABLE) {
            // Report a poor image and wait for the next swipe instead of
            // matching it.
            send_acquired_notice(vdev, 1);
            continue;
        }
        tz.fp_wsm->cmd = vfmMatchImageToTemplates;
        tz.fp_wsm->input.len = 0x14;
        tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
        memset(tz.g_addrs.input_buf, 0, 0x14);
        ((uint32_t*)(tz.g_addrs.input_buf))[0] = 1;
        ((uint32_t*)(tz.g_addrs.input_buf))[1] = MATCH_ACCURACY;
        ((uint32_t*)(tz.g_addrs.input_buf))[2] = time(NULL);
        ((uint32_t*)(tz.g_addrs.input_buf))[3] = 0x1;
        // The count, descriptors and bytes all come from one snapshot.
        tz.fp_wsm->templates_len = db_snapshot_templates(vdev, &snap, tz.g_ext_addrs.input_buf,
                                                         TEMPLATES_BUFFER_LENGTH);
        for (int i = 0; i < snap.count; i++) {
            tz.fp_wsm->cmd_custom[i].len = snap.len[i];
            tz.fp_wsm->cmd_custom[i].addr = tz.g_ext_addrs.input_addr + snap.offset[i];
        }
        retry = vcs_match_retry(snap.gid);
        ((uint32_t*)(tz.g_addrs.input_buf))[4] = retry ? 1 : 0;
        tz.fp_wsm->output.len = 0x5c;
        tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
        tz.fp_wsm->ext_output.len = FINGER_DATA_MAX_LENGTH;
        tz.fp_wsm->ext_output.addr = tz.g_ext_addrs.output_addr;
        tz_transact();
        if (tz.fp_wsm->return_cmd != vfmMatchImageToTemplatesRsp) {
            ALOGE("%s:send vfmMatchImageToTemplates error", __FUNCTION__);
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
            goto out;
        }
        if (tz.fp_wsm->return_code != 0) {
            vcs_count_match(snap.gid, retry, false);
            if (vcs_report_short(tz.capture_status)) {
                // Ask for a longer swipe without counting a failed attempt.
                send_acquired_info(vdev, FINGERPRINT_ACQUIRED_TOO_FAST);
                continue;
            }
            send_acquired_notice(vdev, 0);
            send_rejected_notice(vdev);
            continue;
        }
        // Word 20 (offset 0x50) is the index of the matched candidate.
        index = ((uint32_t*)tz.g_addrs.output_buf)[20];
        if (index < (uint32_t)snap.count) {
            fingerindex = snap.fid[index];
        }
        ALOGV("Auth fingerindex=%d", fingerindex);
        if (fingerindex == 0) {
            ALOGE("The trustlet matched an unknown template");
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
            goto out;
        }

        // The trustlet releases only the payload bound to the matched enrollment.
        tz.fp_wsm->cmd = vfmPayloadRelease;
        tz.fp_wsm->input.len = PAYLOAD_MAX_LENGTH;
        tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
        memcpy(tz.g_addrs.input_buf, snap.payload[index], PAYLOAD_MAX_LENGTH);
        tz.fp_wsm->output.len = 0x24;
        tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
        tz_transact();
        // The released identity must be the one bound at enrollment.
        if ((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmPayloadReleaseRsp) ||
            tz.fp_wsm->output.len != sizeof(PAYLOAD_IDENTITY) ||
            memcmp(tz.g_addrs.output_buf, PAYLOAD_IDENTITY, sizeof(PAYLOAD_IDENTITY)) != 0) {
            ALOGE("vfmPayloadRelease failed: result %u, %u bytes", tz.fp_wsm->return_code,
                  tz.fp_wsm->output.len);
            vcs_count_match(snap.gid, retry, false);
            fingerindex = 0;
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
            goto out;
        }
        if (!db_snapshot_current(vdev, &snap, index)) {
            ALOGE("Finger %d changed during the match", fingerindex);
            fingerindex = 0;
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
            goto out;
        }
        vcs_count_match(snap.gid, retry, true);
        break;
    }
out:
    // The TA exports its token and shuts down while the sensor still runs.
    vcs_uninit();
    sensor_uninit();
    if (fingerindex) {
        send_authenticated_notice(vdev, fingerindex);
    }
    set_tz_state(STATE_IDLE);
    return NULL;
}

/*
 * cmd: 1.vfmEnrollBegin
 *      2.vendorUnknownA
 *      3.vcs_start_capture * 8
 *      4.vfmEnrollAddImage
 *      5.vfmEnrollFinish
 *      6.vfmPayloadBind
 *      7.vfmEnrollmentPasswordSet
 */

void* vcs_enroll(void* vdev) {
    int count = 8;
    int ret = 0;
    int i = 0;

    int idx = 1;
    for (idx = 1; idx <= MAX_NUM_FINGERS; idx++) {
        if (!tz.finger[idx].exist) {
            break;
        }
    }
    // The slots can fill between the request and this worker.
    if (idx > MAX_NUM_FINGERS) {
        send_error_notice(vdev, FINGERPRINT_ERROR_NO_SPACE);
        goto out;
    }

    tz.fp_wsm->cmd = vfmEnrollBegin;
    tz.fp_wsm->enroll_fp_idx = idx;
    tz.fp_wsm->input.addr = 0;
    tz.fp_wsm->input.len = 0;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmEnrollBeginRsp)) {
        ALOGE("send EnrollBegin error");
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    tz.fp_wsm->cmd = vfmVendorDefinedOperation;
    tz.fp_wsm->vendor_cmd = vendorUnknownA;
    tz.fp_wsm->input.addr = 0;
    tz.fp_wsm->input.len = 0;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    tz.fp_wsm->output.len = 0x4;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmVendorDefinedOperationRsp)) {
        ALOGE("send vendorUnknownA error");
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    while (get_tz_state() == STATE_ENROLL) {
        ret = vcs_start_capture(vdev, 0);
        if (ret == -EIO)
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        if (ret)
            goto out;
        tz.fp_wsm->cmd = vfmEnrollAddImage;
        tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
        tz.fp_wsm->output.len = 0x8;
        memset(tz.g_addrs.output_buf, 0, 0x8);
        tz_transact();
        if (tz.fp_wsm->return_cmd != vfmEnrollAddImageRsp) {
            ALOGE("%s:send vfmEnrollAddImage error", __FUNCTION__);
            send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
            goto out;
        }
        if (tz.fp_wsm->return_code != 0) {
            send_acquired_notice(vdev, tz.fp_wsm->return_code);
            continue;
        }
        count--;
        if (tz.g_addrs.output_buf[0] == 0x1)
            count = 0;
        if (tz.g_addrs.output_buf[0] != 0x1 && count == 0)
            count = 1;
        if (count == 0)
            break;
        send_enroll_notice(vdev, idx, count);
    }
    if (get_tz_state() != STATE_ENROLL) {
        goto out;
    }
    tz.fp_wsm->cmd = vfmEnrollFinish;
    tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
    tz.fp_wsm->input.len = AUTH_SESSION_TOKEN_LENGTH;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    tz.fp_wsm->output.len = FINGER_DATA_MAX_LENGTH;
    memcpy(tz.g_addrs.input_buf, &tz.auth_session_token, AUTH_SESSION_TOKEN_LENGTH);
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmEnrollFinishRsp)) {
        ALOGE("Send vfmEnrollFinish error");
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    // The trustlet sets the output length to that of the template.
    if (tz.fp_wsm->output.len < 1 || tz.fp_wsm->output.len > FINGER_DATA_MAX_LENGTH) {
        ALOGE("vfmEnrollFinish returned a template of %u bytes", tz.fp_wsm->output.len);
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    if (template_length(tz.g_addrs.output_buf, tz.fp_wsm->output.len) != tz.fp_wsm->output.len) {
        ALOGE("vfmEnrollFinish returned a malformed template");
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    tz.finger[idx].data_len = tz.fp_wsm->output.len;
    memcpy(&tz.finger[idx].data, tz.g_addrs.output_buf, tz.finger[idx].data_len);
    // The trustlet binds the payload on the first call when the short
    // buffer is large enough, and a second call then fails with 5, so the
    // larger buffer is tried only after a failed first call.
    for (i = 0; i < 2; i++) {
        tz.fp_wsm->cmd = vfmPayloadBind;
        tz.fp_wsm->unknown2 = 0x1;
        tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
        tz.fp_wsm->input.len = sizeof(PAYLOAD_IDENTITY);
        memcpy(tz.g_addrs.input_buf, PAYLOAD_IDENTITY, sizeof(PAYLOAD_IDENTITY));
        tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
        if (i == 0) {
            tz.fp_wsm->output.len = 0x70;
        }
        if (i == 1) {
            tz.fp_wsm->output.len = PAYLOAD_MAX_LENGTH;
        }
        tz_transact();
        if ((tz.fp_wsm->return_code == 0) && (tz.fp_wsm->return_cmd == vfmPayloadBindRsp)) {
            break;
        }
    }
    if ((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmPayloadBindRsp)) {
        ALOGE("Send vfmPayloadBind error %u", tz.fp_wsm->return_code);
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    memcpy(&tz.finger[idx].payload, tz.g_addrs.output_buf, PAYLOAD_MAX_LENGTH);
    if (db_write_to_db(vdev, false, idx)) {
        ALOGE("Storing the template failed");
        memset(&tz.finger[idx], 0, sizeof(finger_t));
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
        goto out;
    }
    tz.finger[idx].exist = true;
    send_enroll_notice(vdev, idx, 0);
out:
    vcs_cancel_timeout();
    vcs_uninit();
    sensor_uninit();
    set_tz_state(STATE_IDLE);
    return NULL;
}

// Request cancellation and wake the enrollment timeout thread.
void vcs_cancel_timeout() {
    pthread_mutex_lock(&tz.timeout.lock);
    tz.timeout.cancelled = true;
    pthread_cond_signal(&tz.timeout.cond);
    pthread_mutex_unlock(&tz.timeout.lock);
}

void* vcs_timeout(void* vdev) {
    struct timespec deadline;
    int ret = 0;
    bool fire;

    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += tz.timeout.timeout;
    pthread_mutex_lock(&tz.timeout.lock);
    while (!tz.timeout.cancelled && ret != ETIMEDOUT) {
        ret = pthread_cond_timedwait(&tz.timeout.cond, &tz.timeout.lock, &deadline);
    }
    fire = !tz.timeout.cancelled;
    pthread_mutex_unlock(&tz.timeout.lock);

    if (fire) {
        ALOGI("Enroll timeout! Exit!");
        int flag = 0;
        if (get_tz_state() == STATE_ENROLL) {
            set_tz_state(STATE_CANCEL);
            ioctl(sensor.fd, VFSSPI_IOCTL_SET_DRDY_INT, &flag);
            pthread_mutex_lock(&sensor.lock);
            pthread_cond_broadcast(&sensor.cond);
            pthread_mutex_unlock(&sensor.lock);
        }
        send_error_notice(vdev, FINGERPRINT_ERROR_TIMEOUT);
    }
    return NULL;
}

int vcs_start_authenticate(void *vdev) {
    int times = 0;
    for (times = 0; times < 5; times++)
        if (get_tz_state() != STATE_IDLE) {
            ALOGE("%s:Sensor is busy!", __FUNCTION__);
            if (times < 4) {
                usleep(100000);
                continue;
            }
            return -1;
        }
    set_tz_state(STATE_SCAN);
    tz.capture_aborted = false;
    int ret = 0;

    sensor_init();

    ret = vcs_init();
    if (!ret) {
        ret = pthread_create(&tz.worker, NULL, vcs_authenticate, vdev);
        if (ret) {
            ALOGE("Can't create authenticate thread!!");
        }
    }
    if (ret) {
        vcs_uninit();
        sensor_uninit();
        set_tz_state(STATE_IDLE);
        return -1;
    }
    tz.worker_running = true;
    return 0;
}

int vcs_start_enroll(void *vdev, uint32_t timeout) {
    if (get_tz_state() != STATE_IDLE) {
        ALOGE("%s:Sensor is busy!", __FUNCTION__);
        return -1;
    }
    set_tz_state(STATE_ENROLL);
    tz.capture_aborted = false;
    int ret = 0;

    sensor_init();

    ret = vcs_init();
    if (!ret) {
        ret = pthread_create(&tz.worker, NULL, vcs_enroll, vdev);
        if (ret) {
            ALOGE("Can't create enroll thread!!");
        }
    }
    if (ret) {
        vcs_uninit();
        sensor_uninit();
        set_tz_state(STATE_IDLE);
        return -1;
    }
    tz.worker_running = true;
    if (timeout) {
        pthread_attr_t attr;
        tz.timeout.timeout = timeout;
        tz.timeout.cancelled = false;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tz.timeout.timeout_thread, &attr, vcs_timeout, vdev)) {
            ALOGE("Can't create timeout thread!!");
        }
        pthread_attr_destroy(&attr);
    }
    return 0;
}

/*
 * cmd: vendorGetAuthToken
 */
int vcs_update_auth_token() {
    for (int i = 0;i < 2; i++) {
        tz.fp_wsm->cmd = vfmVendorDefinedOperation;
        tz.fp_wsm->vendor_cmd = vendorGetAuthToken;
        tz.fp_wsm->output.len = 0x9c;
        if (i == 0)
          tz.fp_wsm->output.len = 0xa0;
        tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
        tz_transact();
        if (tz.fp_wsm->output.len == 0x9c) {
            break;
        }
    }
    if ((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmVendorDefinedOperationRsp)) {
        ALOGE("send vendorGetAuthToken failed, TA result=%d", tz.fp_wsm->return_code);
        return -1;
    }
    memcpy(&tz.auth_token, tz.g_addrs.output_buf, AUTH_TOKEN_LENGTH);
    return 0;
}

/*
 * cmd: vfmAuthSessionBegin
 */

int vcs_start_auth_session() {
    if (!tz.init) {
        return -1;
    }
    tz.fp_wsm->cmd = vfmAuthSessionBegin;
    tz.fp_wsm->output.len = 0x20;
    tz.fp_wsm->output.addr = tz.g_addrs.output_addr;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmAuthSessionBeginRsp)) {
        ALOGE("send vfmAuthSessionBegin failed, TA result=%d", tz.fp_wsm->return_code);
        return -1;
    }
    memcpy(&tz.auth_session_token, tz.g_addrs.output_buf, AUTH_SESSION_TOKEN_LENGTH);
    tz.auth_session_opend = true;
    return 0;
}

/*
 * cmd: vfmAuthSessionEnd
 */

int vcs_stop_auth_session() {
    if (!tz.init) {
        return -1;
    }
    tz.fp_wsm->cmd = vfmAuthSessionEnd;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmAuthSessionEndRsp)) {
        ALOGE("send vfmAuthSessionEnd failed, TA result=%d", tz.fp_wsm->return_code);
    }
    memset(tz.auth_session_token, 0, AUTH_SESSION_TOKEN_LENGTH);
    tz.auth_session_opend = false;
    return 0;
}

/*
 * cmd: 1.vfmInitialize
 *      2.vendorEnterAuthSession
 *      3.vfmDeviceInitialize
 *      4.vfmDeviceCalibrate
 */

int vcs_resume() {
    tz.fp_wsm->cmd = vfmInitialize;
    tz.fp_wsm->input.len = 4;
    tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
    memset(tz.g_addrs.input_buf, 0, 4);
    //qcom sets something to 2 here, we don't seem to do it
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmInitializeRsp)) {
        ALOGE("send vfmInitialize failed, TA result=%d", tz.fp_wsm->return_code);
        return -1;
    }

    if (tz.auth_session_opend) {
        tz.fp_wsm->cmd = vfmVendorDefinedOperation;
        tz.fp_wsm->vendor_cmd = vendorEnterAuthSession;
        tz.fp_wsm->input.len = 0x9c;
        tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
        memcpy(tz.g_addrs.input_buf, &tz.auth_token, 0x9c);
        tz_transact();
        if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmVendorDefinedOperationRsp)) {
            ALOGE("send EnterAuthSession failed, TA result=%d", tz.fp_wsm->return_code);
            return -1;
        }
    }

    tz.fp_wsm->cmd = vfmDeviceInitialize;
    tz.fp_wsm->input.len = 0;
    tz.fp_wsm->input.addr = tz.g_addrs.input_addr;
    tz_transact();
    if((tz.fp_wsm->return_code != 0) || (tz.fp_wsm->return_cmd != vfmDeviceInitializeRsp)) {
        ALOGE("send vfmDeviceInitialize failed, TA result=%d", tz.fp_wsm->return_code);
        return -1;
    }

    return vcs_device_calibrate();
}

/*
 * cmd: vfmUninitialize
 * set bandwidth to low and shutdown app
 */

int vcs_uninit() {
    if (!tz.init) {
        return 0;
    }
    if (tz.auth_session_opend) {
        vcs_update_auth_token();
    }

    tz.fp_wsm->cmd = vfmUninitialize;
    tz_transact();

    vcs_init_cleanup(true, true, true);

    tz.init = false;
    ALOGV("Closed securefp TA");
    return 0;
}

/*
 * The secure buffer takes the whole secure DMA ION pool, so it is set up
 * once and kept until the HAL is closed.
 */
int tz_secure_buffer_init() {
    if (tz.ion_buf) {
        return 0;
    }
    tz.fd_crypt_mem = open("/dev/s5p-smem", O_RDWR | O_CLOEXEC);
    tz.fd_ion = open("/dev/ion", O_RDWR | O_CLOEXEC);
    tz.secfd_info.fd_ion_handle = -1;
    if (tz.fd_crypt_mem < 0 || tz.fd_ion < 0) {
        ALOGE("Opening the secure memory devices failed");
        goto fail;
    }
    if (ion_alloc_fd(tz.fd_ion, SECURE_BUFFER_LENGTH, 0, 0x10, 0x80000,
                     &tz.secfd_info.fd_ion_handle) || tz.secfd_info.fd_ion_handle < 0) {
        ALOGE("Allocating the secure ION buffer failed");
        goto fail;
    }
    tz.ion_buf = mmap(NULL, SECURE_BUFFER_LENGTH, PROT_READ | PROT_WRITE, MAP_SHARED,
                      tz.secfd_info.fd_ion_handle, 0);
    if (tz.ion_buf == MAP_FAILED) {
        ALOGE("Mapping the secure ION buffer failed");
        tz.ion_buf = NULL;
        goto fail;
    }
    /* The secure memory driver returns the buffer's physical address. */
    if (ioctl(tz.fd_crypt_mem, 0xc0085308, &tz.secfd_info) || !tz.secfd_info.ion_phys_addr) {
        ALOGE("Getting the secure ION buffer address failed");
        goto fail;
    }
    return 0;

fail:
    tz_secure_buffer_release();
    return -1;
}

void tz_secure_buffer_release() {
    if (tz.ion_buf) {
        munmap(tz.ion_buf, SECURE_BUFFER_LENGTH);
        tz.ion_buf = NULL;
    }
    if (tz.secfd_info.fd_ion_handle >= 0) {
        close(tz.secfd_info.fd_ion_handle);
    }
    tz.secfd_info.fd_ion_handle = -1;
    tz.secfd_info.ion_phys_addr = 0;
    if (tz.fd_ion >= 0) {
        close(tz.fd_ion);
    }
    tz.fd_ion = -1;
    if (tz.fd_crypt_mem >= 0) {
        close(tz.fd_crypt_mem);
    }
    tz.fd_crypt_mem = -1;
}

/*
 * start app and set bandwidth to high
 * Call vcs_resume
 */

mcUuid_t dr_uuid = {
    0xff, 0xff, 0xff, 0xff, 0xd0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0e };

mcUuid_t ta_uuid = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0e };


/* Allocates and maps one bulk buffer of the trustlet session. */
static int map_bulk(uint8_t **buf, uint32_t *addr, uint32_t *len, mcBulkMap_t *map,
                    uint32_t size) {
    *buf = malloc(size);
    if (*buf == NULL) {
        return -1;
    }
    if (mcMap(&tz.ta_session, *buf, size, map) != MC_DRV_OK) {
        free(*buf);
        *buf = NULL;
        return -1;
    }
    *len = size;
    *addr = (uint32_t)map->sVirtualAddr;
    return 0;
}

static void unmap_bulk(uint8_t **buf, uint32_t *addr, uint32_t *len, mcBulkMap_t *map) {
    if (*buf == NULL) {
        return;
    }
    mcUnmap(&tz.ta_session, *buf, map);
    free(*buf);
    *buf = NULL;
    *addr = 0;
    *len = 0;
}

/* Undoes a partial vcs_init(). */
static void vcs_init_cleanup(bool device, bool dr_session, bool ta_session) {
    if (ta_session) {
        unmap_bulk(&tz.g_ext_addrs.output_buf, &tz.g_ext_addrs.output_addr,
                   &tz.g_ext_addrs.output_len, &tz.g_ext_addrs.output_map);
        unmap_bulk(&tz.g_ext_addrs.input_buf, &tz.g_ext_addrs.input_addr,
                   &tz.g_ext_addrs.input_len, &tz.g_ext_addrs.input_map);
        unmap_bulk(&tz.g_addrs.output_buf, &tz.g_addrs.output_addr,
                   &tz.g_addrs.output_len, &tz.g_addrs.output_map);
        unmap_bulk(&tz.g_addrs.input_buf, &tz.g_addrs.input_addr,
                   &tz.g_addrs.input_len, &tz.g_addrs.input_map);
        mcCloseSession(&tz.ta_session);
    }
    if (dr_session) {
        mcCloseSession(&tz.dr_session);
    }
    if (tz.fp_wsm) {
        mcFreeWsm(MC_DEVICE_ID_DEFAULT, (uint8_t*)tz.fp_wsm);
        tz.fp_wsm = NULL;
    }
    if (tz.drv_wsm) {
        mcFreeWsm(MC_DEVICE_ID_DEFAULT, tz.drv_wsm);
        tz.drv_wsm = NULL;
    }
    if (device) {
        mcCloseDevice(MC_DEVICE_ID_DEFAULT);
    }
}

int vcs_init() {
    bool dr_session = false;
    bool ta_session = false;

    if (tz.init) {
        ALOGI("securefp TA is already running!");
        return 0;
    }

    if (mcOpenDevice(MC_DEVICE_ID_DEFAULT) != MC_DRV_OK) {
        ALOGE("Opening MobiCore device failed");
        return -1;
    }

    if (mcMallocWsm(MC_DEVICE_ID_DEFAULT, 0, 300, &tz.drv_wsm, 0) != MC_DRV_OK) {
        ALOGE("Allocating secure driver WSM failed");
        tz.drv_wsm = NULL;
        goto fail;
    }

    if (mcMallocWsm(MC_DEVICE_ID_DEFAULT, 0, 300, (uint8_t**)&tz.fp_wsm, 0) != MC_DRV_OK) {
        ALOGE("Allocating TA WSM failed");
        tz.fp_wsm = NULL;
        goto fail;
    }

    if (mcOpenSession(&tz.dr_session, &dr_uuid, tz.drv_wsm, 300) != MC_DRV_OK) {
        ALOGE("Loading secure driver failed");
        goto fail;
    }
    dr_session = true;

    if (mcOpenSession(&tz.ta_session, &ta_uuid, (uint8_t*)tz.fp_wsm, 300) != MC_DRV_OK) {
        ALOGE("Loading securefp app failed");
        goto fail;
    }
    ta_session = true;

    if (map_bulk(&tz.g_addrs.input_buf, &tz.g_addrs.input_addr, &tz.g_addrs.input_len,
                 &tz.g_addrs.input_map, BULK_BUFFER_LENGTH) ||
        map_bulk(&tz.g_addrs.output_buf, &tz.g_addrs.output_addr, &tz.g_addrs.output_len,
                 &tz.g_addrs.output_map, BULK_BUFFER_LENGTH) ||
        map_bulk(&tz.g_ext_addrs.input_buf, &tz.g_ext_addrs.input_addr,
                 &tz.g_ext_addrs.input_len, &tz.g_ext_addrs.input_map, TEMPLATES_BUFFER_LENGTH) ||
        map_bulk(&tz.g_ext_addrs.output_buf, &tz.g_ext_addrs.output_addr,
                 &tz.g_ext_addrs.output_len, &tz.g_ext_addrs.output_map, BULK_BUFFER_LENGTH)) {
        ALOGE("Mapping the trustlet buffers failed");
        goto fail;
    }

    if (tz_secure_buffer_init()) {
        goto fail;
    }
    tz.fp_wsm->ion_phys_addr = tz.secfd_info.ion_phys_addr;
    memset(tz.ion_buf, 0, SECURE_BUFFER_LENGTH);

    tz.init = true;

    ALOGV("securefp TA init success!");
    if (vcs_resume()) {
        vcs_uninit();
        return -1;
    }
    return 0;

fail:
    vcs_init_cleanup(true, dr_session, ta_session);
    return -1;
}
