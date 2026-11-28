/*
 * Copyright (C) 2016 The Android Open Source Project
 * Copyright (C) 2016 The Mokee Project
 * Copyright (C) 2016 The CyanogenMod Project
 * Modifications copyright (C) 2026 eightscrow
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "FingerprintHal_universal5420"
#define LOG_NDEBUG 1

#include <errno.h>
#include <endian.h>
#include <fcntl.h>
#include <inttypes.h>
#include <malloc.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <cutils/log.h>
#include <sys/ioctl.h>

#include <hardware/hardware.h>
#include <hardware/fingerprint.h>

#include "fp_k3gxx.h"
#include "fingerprint_tz.h"
#include "hash.h"

typedef struct vcs_fingerprint_device_t {
    fingerprint_device_t device;  // "inheritance"
    uint64_t op_id;
    uint64_t challenge;
    uint64_t user_id;
    uint64_t group_id;
    uint64_t secure_user_id;
    uint64_t authenticator_id;
    uint32_t active_gid;
    sqlite3 *db;
    pthread_mutex_t lock;
} vcs_fingerprint_device_t;

extern trust_zone_t tz;
vcs_sensor_t sensor;

/***************************************Sensor***************************************/
int sensor_uninit() {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    int ret = 0;
    if (!sensor.init)
        return ret;
    ioctl(sensor.fd, VFSSPI_IOCTL_RESET_SPI_CONFIGURATION);
    ioctl(sensor.fd, VFSSPI_IOCTL_DISABLE_SPI_CLOCK);
    ioctl(sensor.fd, VFSSPI_IOCTL_DEVICE_SUSPEND);
    ioctl(sensor.fd, VFSSPI_IOCTL_POWER_OFF);
    sensor.init = false;
    return ret;
}

int sensor_init() {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    int ret = 0;
    int clock = 0;
    if (sensor.init)
        return ret;
    ioctl(sensor.fd, VFSSPI_IOCTL_POWER_ON);
    clock = 65535;
    ioctl(sensor.fd, VFSSPI_IOCTL_SET_CLK, &clock);
    ioctl(sensor.fd, VFSSPI_IOCTL_DEVICE_RESET);
    ioctl(sensor.fd, VFSSPI_IOCTL_SET_SPI_CONFIGURATION);
    clock = 4800;
    ioctl(sensor.fd, VFSSPI_IOCTL_SET_CLK, &clock);
    sensor.init = true;
    return ret;
}

/*
 * The data-ready interrupt arrives as SIGUSR2. The handler only writes a
 * byte to a pipe (async-signal-safe); a thread does the work with locks.
 */
static int signal_pipe[2] = {-1, -1};
static pthread_t signal_thread;
static bool signal_thread_running;

#define SIGNAL_DATA_READY 1
#define SIGNAL_STOP 0

static void sensor_signal_handler(int __unused signum) {
    int saved_errno = errno;
    char c = SIGNAL_DATA_READY;
    if (write(signal_pipe[1], &c, 1) < 0) {
        // Nothing safe to do here; a lost interrupt only delays a capture.
    }
    errno = saved_errno;
}

static void sensor_process_signal() {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    int flag = 0;
    vcs_cancel_timeout();
    pthread_mutex_lock(&sensor.lock);
    if (get_tz_state() != STATE_IDLE && get_tz_state() != STATE_CANCEL)
        sensor.signal = true;
    ioctl(sensor.fd, VFSSPI_IOCTL_SET_DRDY_INT, &flag);
    pthread_cond_signal(&sensor.cond);
    pthread_mutex_unlock(&sensor.lock);
}

static void* sensor_signal_loop(void __unused *arg) {
    char c;
    for (;;) {
        ssize_t n = read(signal_pipe[0], &c, 1);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0 || c == SIGNAL_STOP) {
            break;
        }
        sensor_process_signal();
    }
    return NULL;
}

static void sensor_unregister() {
    if (signal_thread_running) {
        char c = SIGNAL_STOP;
        if (write(signal_pipe[1], &c, 1) == 1) {
            pthread_join(signal_thread, NULL);
        }
        signal_thread_running = false;
    }
    if (signal_pipe[0] >= 0) {
        close(signal_pipe[0]);
    }
    if (signal_pipe[1] >= 0) {
        close(signal_pipe[1]);
    }
    signal_pipe[0] = signal_pipe[1] = -1;
}

int sensor_register() {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    struct vfsspi_iocRegSignal usrSignal;
    int ret = 0;
    struct sigaction sa_usr;

    if (pipe2(signal_pipe, O_CLOEXEC)) {
        ALOGE("Creating the signal pipe failed");
        return -1;
    }
    if (pthread_create(&signal_thread, NULL, sensor_signal_loop, NULL)) {
        ALOGE("Creating the signal thread failed");
        sensor_unregister();
        return -1;
    }
    signal_thread_running = true;
    memset(&sa_usr, 0, sizeof(sa_usr));
    sa_usr.sa_flags = SA_RESTART;
    sa_usr.sa_handler = sensor_signal_handler;
    sigemptyset(&sa_usr.sa_mask);
    sigaction(SIGUSR2, &sa_usr, NULL);
    usrSignal.userPID = getpid();
    usrSignal.signalID = SIGUSR2;
    ioctl(sensor.fd, VFSSPI_IOCTL_REGISTER_DRDY_SIGNAL, &usrSignal);
    return ret;
}

int sensor_capture_start() {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    int ret = 0;
    int flag = 1;
    ret = ioctl(sensor.fd, VFSSPI_IOCTL_SET_DRDY_INT, &flag);
    return ret;
}

/***************************************Database***************************************/
int db_check_and_create_table(void* device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    char* errmsg;
    int ret = 0;
    char cmd[MAX_DATABASE_CMD];
    sprintf(cmd, "create table gid_%d(id integer, data blob, payload blob)", vdev->active_gid);
    ret = sqlite3_exec(vdev->db, cmd, NULL, NULL, &errmsg);
    return ret;
}

int db_read_to_tz(void* device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret = 0;
    char cmd[MAX_DATABASE_CMD];
    sqlite3_stmt *stat;

    db_check_and_create_table(vdev);

    memset(tz.finger, 0, sizeof(tz.finger));
    snprintf(cmd, sizeof(cmd), "select * from gid_%d", vdev->active_gid);
    if (sqlite3_prepare(vdev->db, cmd, -1, &stat, 0) != SQLITE_OK) {
        ALOGE("Reading the finger database failed");
        return -1;
    }
    while(1) {
        ret = sqlite3_step(stat);
        if (ret != SQLITE_ROW) {
            break;
        }
        int id = sqlite3_column_int(stat, 0);
        const void *data = sqlite3_column_blob(stat, 1);
        const void *payload = sqlite3_column_blob(stat, 2);
        int row_len = sqlite3_column_bytes(stat, 1);
        uint32_t data_len = 0;
        if (data != NULL && row_len > 0 && row_len <= FINGER_DATA_MAX_LENGTH) {
            data_len = template_length(data, (uint32_t)row_len);
        }
        if (id < 1 || id > MAX_NUM_FINGERS || payload == NULL || data_len == 0 ||
            data_len != (uint32_t)row_len ||
            sqlite3_column_bytes(stat, 2) != PAYLOAD_MAX_LENGTH) {
            ALOGE("Skipping a malformed template entry (id %d)", id);
            continue;
        }
        memcpy(tz.finger[id].data, data, data_len);
        tz.finger[id].data_len = data_len;
        memcpy(tz.finger[id].payload, payload, PAYLOAD_MAX_LENGTH);
        ALOGV("read fingerprint data from database: id=%d", id);
        tz.finger[id].exist = true;
    }
    sqlite3_finalize(stat);

    return 0;
}

int db_write_to_db(void* device, bool remove, int fid) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    char* errmsg;
    int ret = 0;
    char cmd[MAX_DATABASE_CMD];
    sqlite3_stmt *stat;
    if (remove) {
        sprintf(cmd, "delete from gid_%d where id=%d", vdev->active_gid, fid);
        ret = sqlite3_exec(vdev->db, cmd, NULL, NULL, &errmsg);
        if (ret != SQLITE_OK) {
            ALOGE("Remove finger from database failed!");
            return -1;
        }
        memset(&tz.finger[fid], 0, sizeof(finger_t));
    } else {
        snprintf(cmd, sizeof(cmd), "insert into gid_%d(id, data, payload) values( %d, ?, ?)",
                 vdev->active_gid, fid);
        if (sqlite3_prepare(vdev->db, cmd, -1, &stat, 0) != SQLITE_OK) {
            ALOGE("Add finger to database failed!");
            return -1;
        }
        sqlite3_bind_blob(stat, 1, tz.finger[fid].data, (int)tz.finger[fid].data_len, NULL);
        sqlite3_bind_blob(stat, 2, tz.finger[fid].payload, (int)PAYLOAD_MAX_LENGTH, NULL);
        ret = sqlite3_step(stat);
        sqlite3_finalize(stat);
        if (ret != SQLITE_DONE) {
            ALOGE("Add finger to database failed!");
            return -1;
        }
    }
    return 0;
}

/*
 * Packs the active group's templates into buf one after another and
 * records where each one went. Under the lock a group reload or a removal
 * cannot change the slots halfway.
 */
int db_snapshot_templates(void* device, template_snapshot_t* snap, uint8_t* buf,
                          uint32_t buf_len) {
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    uint32_t offset = 0;

    memset(snap, 0, sizeof(*snap));
    pthread_mutex_lock(&vdev->lock);
    snap->gid = vdev->active_gid;
    for (int idx = 1; idx <= MAX_NUM_FINGERS; idx++) {
        finger_t *finger = &tz.finger[idx];
        if (!finger->exist || finger->data_len > buf_len - offset) {
            continue;
        }
        memcpy(&buf[offset], finger->data, finger->data_len);
        snap->fid[snap->count] = idx;
        snap->offset[snap->count] = offset;
        snap->len[snap->count] = finger->data_len;
        memcpy(snap->payload[snap->count], finger->payload, PAYLOAD_MAX_LENGTH);
        snap->count++;
        offset += finger->data_len;
    }
    pthread_mutex_unlock(&vdev->lock);
    return snap->count;
}

/* Whether the slot of a snapshot entry still holds that enrollment. */
bool db_snapshot_current(void* device, const template_snapshot_t* snap, int index) {
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    finger_t *finger = &tz.finger[snap->fid[index]];
    bool current;

    pthread_mutex_lock(&vdev->lock);
    current = vdev->active_gid == snap->gid && finger->exist &&
              finger->data_len == snap->len[index] &&
              memcmp(finger->payload, snap->payload[index], PAYLOAD_MAX_LENGTH) == 0;
    pthread_mutex_unlock(&vdev->lock);
    return current;
}

int db_init(void* device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret = 0;
    ret = sqlite3_open(FINGER_DATABASE_FILENAME, &vdev->db);
    if (ret != SQLITE_OK) {
        ALOGE("Open finger database failed!");
        return -1;
    }
    return db_read_to_tz(vdev);
}

int db_uninit(void* device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret = 0;
    ret = sqlite3_close(vdev->db);
    if (ret != SQLITE_OK) {
        ALOGE("Close finger database failed!");
    }
    return ret;
}

/***************************************notice***************************************/
fingerprint_acquired_info_t convert_ret_to_acquired_info(int acquired_ret) {
    ALOGV("----------------> %s ----------------->acquired_ret=%d", __FUNCTION__, acquired_ret);
    fingerprint_acquired_info_t ret = FINGERPRINT_ACQUIRED_GOOD;
    switch (acquired_ret) {
        case 0:
            break;
        default:
            ret = FINGERPRINT_ACQUIRED_INSUFFICIENT;
    }
    return ret;
}

void send_error_notice(void* device, int error_info_int) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    fingerprint_error_t error_info = (fingerprint_error_t)error_info_int;

    fingerprint_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = FINGERPRINT_ERROR;
    msg.data.error = error_info;
    ALOGV("recevied error notice! error_info=%d", (int)error_info);

    pthread_mutex_lock(&vdev->lock);
    vdev->device.notify(&msg);
    pthread_mutex_unlock(&vdev->lock);

    return;
}

void send_acquired_notice(void* device, int acquired_ret) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    send_acquired_info(device, convert_ret_to_acquired_info(acquired_ret));
}

/* Sends a fingerprint_acquired_info_t value. */
void send_acquired_info(void *device, int acquired_info) {
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    fingerprint_msg_t acqu_msg;
    memset(&acqu_msg, 0, sizeof(acqu_msg));
    acqu_msg.type = FINGERPRINT_ACQUIRED;
    acqu_msg.data.acquired.acquired_info = (fingerprint_acquired_info_t)acquired_info;
    ALOGI("acqu_info=%d", (int)acquired_info);

    pthread_mutex_lock(&vdev->lock);
    vdev->device.notify(&acqu_msg);
    pthread_mutex_unlock(&vdev->lock);

    return;
}

void send_enroll_notice(void* device, int fid, int remaining) {
    ALOGV("----------------> %s -----------------> fid %d", __FUNCTION__, fid);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    if (fid == 0) {
        ALOGE("Fingerprint ID is zero (invalid)");
        return;
    }
    if (vdev->secure_user_id == 0) {
        ALOGE("Secure user ID is zero (invalid)");
        return;
    }

    pthread_mutex_lock(&vdev->lock);

    fingerprint_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = FINGERPRINT_TEMPLATE_ENROLLING;
    msg.data.enroll.finger.fid = fid;
    msg.data.enroll.finger.gid = vdev->active_gid;
    msg.data.enroll.samples_remaining = remaining;
    vdev->device.notify(&msg);

    pthread_mutex_unlock(&vdev->lock);

    return;
}

void send_authenticated_notice(void* device, int fid) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    send_acquired_notice(vdev, FINGERPRINT_ACQUIRED_GOOD);

    fingerprint_msg_t auth_msg;
    memset(&auth_msg, 0, sizeof(auth_msg));
    auth_msg.type = FINGERPRINT_AUTHENTICATED;
    auth_msg.data.authenticated.finger.fid = fid;
    auth_msg.data.authenticated.finger.gid = vdev->active_gid;
    auth_msg.data.authenticated.hat.version = HW_AUTH_TOKEN_VERSION;
    auth_msg.data.authenticated.hat.authenticator_type =
            htobe32(HW_AUTH_FINGERPRINT);
    auth_msg.data.authenticated.hat.challenge = vdev->op_id;
    auth_msg.data.authenticated.hat.authenticator_id = vdev->authenticator_id;
    auth_msg.data.authenticated.hat.user_id = vdev->secure_user_id;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    auth_msg.data.authenticated.hat.timestamp =
            htobe64((uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);

    pthread_mutex_lock(&vdev->lock);
    vdev->device.notify(&auth_msg);
    pthread_mutex_unlock(&vdev->lock);

    return;
}

void send_remove_notice(void* device, int fid, int remaining) {
    ALOGV("----------------> %s ----------------->fid=%d", __FUNCTION__, fid);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    fingerprint_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = FINGERPRINT_TEMPLATE_REMOVED;
    msg.data.removed.finger.fid = fid;
    msg.data.removed.finger.gid = vdev->active_gid;
    msg.data.removed.remaining_templates = remaining;

    pthread_mutex_lock(&vdev->lock);
    vdev->device.notify(&msg);
    pthread_mutex_unlock(&vdev->lock);

    return;
}

// A finger that matched no template: authenticated with fid 0, no token.
void send_rejected_notice(void* device) {
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    fingerprint_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = FINGERPRINT_AUTHENTICATED;
    msg.data.authenticated.finger.gid = vdev->active_gid;

    pthread_mutex_lock(&vdev->lock);
    vdev->device.notify(&msg);
    pthread_mutex_unlock(&vdev->lock);
}

static void send_enumerate_notice(vcs_fingerprint_device_t* vdev, int fid, int remaining) {
    fingerprint_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = FINGERPRINT_TEMPLATE_ENUMERATING;
    msg.data.enumerated.finger.fid = fid;
    msg.data.enumerated.finger.gid = vdev->active_gid;
    msg.data.enumerated.remaining_templates = remaining;

    pthread_mutex_lock(&vdev->lock);
    vdev->device.notify(&msg);
    pthread_mutex_unlock(&vdev->lock);
}

// Waits for the authenticate or enroll worker to end. Never call it with
// vdev->lock held: the worker takes that lock to send its messages.
static void join_worker() {
    if (tz.worker_running) {
        pthread_join(tz.worker, NULL);
        tz.worker_running = false;
    }
}

/***************************************HAL function***************************************/

static uint64_t fingerprint_get_auth_id(struct fingerprint_device* device) {
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    uint64_t authenticator_id = 0;
    pthread_mutex_lock(&vdev->lock);
    vdev->authenticator_id = hash_file(FINGER_DATABASE_FILENAME);
    authenticator_id = vdev->authenticator_id;
    pthread_mutex_unlock(&vdev->lock);

    return authenticator_id;
}

static int fingerprint_set_active_group(struct fingerprint_device *device, uint32_t gid,
        const char __unused *path) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret;
    pthread_mutex_lock(&vdev->lock);
    vdev->active_gid = gid;
    ret = db_read_to_tz(vdev);
    pthread_mutex_unlock(&vdev->lock);

    return ret;
}

static int fingerprint_authenticate(struct fingerprint_device *device,
    uint64_t operation_id, __unused uint32_t gid)
{
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret = 0;
    ALOGI("auth: op_id=%llu ",operation_id);

    if (get_tz_state() == STATE_IDLE) {
        join_worker();
    }
    pthread_mutex_lock(&vdev->lock);

    vdev->op_id = operation_id;
    ret = vcs_start_authenticate(vdev);

    pthread_mutex_unlock(&vdev->lock);

    return ret;
}

static int fingerprint_enroll(struct fingerprint_device *device,
        const hw_auth_token_t *hat,
        uint32_t __unused gid,
        uint32_t timeout_sec) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret = -EINVAL;
    int idx = 1;

    if (!hat) {
        ALOGW("%s: null auth token", __func__);
        return -EPROTONOSUPPORT;
    }
    if (hat->challenge == vdev->challenge) {
        vdev->secure_user_id = hat->user_id;
    } else {
        ALOGW("%s: invalid auth token", __func__);
    }

    if (hat->version != HW_AUTH_TOKEN_VERSION) {
        return -EPROTONOSUPPORT;
    }
    if (hat->challenge != vdev->challenge && !(hat->authenticator_type & HW_AUTH_FINGERPRINT)) {
        return -EPERM;
    }

    vdev->user_id = hat->user_id;

    if (get_tz_state() == STATE_IDLE) {
        join_worker();
    }
    pthread_mutex_lock(&vdev->lock);

    for (idx = 1; idx <= MAX_NUM_FINGERS; idx++) {
        if (!tz.finger[idx].exist) {
            break;
        }
    }
    if (idx > MAX_NUM_FINGERS) {
        pthread_mutex_unlock(&vdev->lock);
        send_error_notice(vdev, FINGERPRINT_ERROR_NO_SPACE);
        return -1;
    }
    ret = vcs_start_enroll(vdev, timeout_sec);

    pthread_mutex_unlock(&vdev->lock);
    ALOGV("enroll ret=%d",ret);

    return ret;
}

static uint64_t fingerprint_pre_enroll(struct fingerprint_device *device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    uint64_t challenge = 0;
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    // A fresh, unpredictable challenge for each enrollment.
    do {
        arc4random_buf(&challenge, sizeof(challenge));
    } while (challenge == 0);

    pthread_mutex_lock(&vdev->lock);
    vdev->challenge = challenge;
    pthread_mutex_unlock(&vdev->lock);

    return challenge;
}

static int fingerprint_post_enroll(struct fingerprint_device* device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    pthread_mutex_lock(&vdev->lock);
    vdev->challenge = 0;
    pthread_mutex_unlock(&vdev->lock);

    return 0;
}

static int fingerprint_cancel(struct fingerprint_device *device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int ret = 0;
    int flag = 0;

    vcs_cancel_timeout();
    if (get_tz_state() != STATE_IDLE && get_tz_state() != STATE_CANCEL) {
        set_tz_state(STATE_CANCEL);
        ioctl(sensor.fd, VFSSPI_IOCTL_SET_DRDY_INT, &flag);
        pthread_mutex_lock(&sensor.lock);
        pthread_cond_broadcast(&sensor.cond);
        pthread_mutex_unlock(&sensor.lock);
    }
    // The worker sends its last message and closes the TA before it ends.
    join_worker();

    // Not really an error, but framework expects us to send it.
    send_error_notice(vdev, FINGERPRINT_ERROR_CANCELED);

    return ret;
}

static int fingerprint_enumerate(struct fingerprint_device *device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    if (device == NULL) {
        ALOGE("Cannot enumerate saved fingerprints with uninitialized params");
        return -1;
    }

    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int fids[MAX_NUM_FINGERS];
    int num = 0;

    pthread_mutex_lock(&vdev->lock);
    for (int idx = 1; idx <= MAX_NUM_FINGERS; idx++) {
        if (tz.finger[idx].exist) {
            fids[num++] = idx;
        }
    }
    pthread_mutex_unlock(&vdev->lock);

    if (num == 0) {
        send_enumerate_notice(vdev, 0, 0);
    }
    for (int i = 0; i < num; i++) {
        send_enumerate_notice(vdev, fids[i], num - i - 1);
    }
    return 0;
}

static int fingerprint_remove(struct fingerprint_device *device,
        uint32_t __unused gid, uint32_t fid) {
    int ret = 0;
    ALOGV("----------------> %s -----------------> fid %d", __FUNCTION__, fid);
    if (device == NULL) {
        ALOGE("Can't remove fingerprint (gid=%d, fid=%d); "
              "device not initialized properly",
              gid, fid);
        return -1;
    }

    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    int fids[MAX_NUM_FINGERS];
    int num = 0;

    if (fid > MAX_NUM_FINGERS) {
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_REMOVE);
        return -EINVAL;
    }

    pthread_mutex_lock(&vdev->lock);
    for (int idx = 1; idx <= MAX_NUM_FINGERS; idx++) {
        if (tz.finger[idx].exist && (fid == 0 || (uint32_t)idx == fid)) {
            fids[num++] = idx;
        }
    }
    pthread_mutex_unlock(&vdev->lock);

    if (fid == 0 && num == 0) {
        // Nothing to remove: one message with fid 0 ends the operation.
        send_remove_notice(vdev, 0, 0);
        return 0;
    }
    for (int i = 0; i < num; i++) {
        pthread_mutex_lock(&vdev->lock);
        ret = db_write_to_db(vdev, true, fids[i]);
        pthread_mutex_unlock(&vdev->lock);
        if (ret) {
            break;
        }
        send_remove_notice(vdev, fids[i], num - i - 1);
    }

    if (ret || num == 0) {
        ALOGE("Can't remove finger %d", fid);
        send_error_notice(vdev, FINGERPRINT_ERROR_UNABLE_TO_REMOVE);
        return -1;
    }

    return 0;
}

static int set_notify_callback(struct fingerprint_device *device,
                               fingerprint_notify_t notify) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    if (device == NULL || notify == NULL) {
        ALOGE("Failed to set notify callback @ %p for fingerprint device %p",
              device, notify);
        return -1;
    }

    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;
    pthread_mutex_lock(&vdev->lock);
    device->notify = notify;
    pthread_mutex_unlock(&vdev->lock);
    ALOGD("fingerprint callback notification set");

    return 0;
}

static int fingerprint_close(hw_device_t* device) {
    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    if (device == NULL) {
        ALOGE("fingerprint hw device is NULL");
        return -1;
    }

    vcs_fingerprint_device_t* vdev = (vcs_fingerprint_device_t*)device;

    fingerprint_cancel(&vdev->device);
    sensor_unregister();

    pthread_mutex_lock(&vdev->lock);
    db_uninit(vdev);
    sensor_init();
    vcs_init();
    vcs_stop_auth_session();
    vcs_uninit();
    sensor_uninit();
    tz_secure_buffer_release();
    pthread_mutex_unlock(&vdev->lock);

    // The sensor, TA and timeout locks are global and outlive the device.
    pthread_mutex_destroy(&vdev->lock);
    free(vdev);
    vdev = NULL;

    if (close(sensor.fd) < 0) {
        ALOGE("Close sensor error!");
    }
    sensor.fd = -1;

    return 0;
}

static int fingerprint_open(const hw_module_t* module, const char __unused *id,
                            hw_device_t** device)
{

    ALOGV("----------------> %s ----------------->", __FUNCTION__);
    if (device == NULL) {
        ALOGE("NULL device on open");
        return -EINVAL;
    }
    vcs_fingerprint_device_t *vdev = (vcs_fingerprint_device_t*)calloc(
            1, sizeof(vcs_fingerprint_device_t));

    if (vdev == NULL) {
        ALOGE("Insufficient memory for fingerprint device");
        return -ENOMEM;
    }

    vdev->device.common.tag = HARDWARE_DEVICE_TAG;
    vdev->device.common.version = FINGERPRINT_MODULE_API_VERSION_2_1;
    vdev->device.common.module = (struct hw_module_t*)module;
    vdev->device.common.close = fingerprint_close;

    vdev->device.pre_enroll = fingerprint_pre_enroll;
    vdev->device.enroll = fingerprint_enroll;
    vdev->device.post_enroll = fingerprint_post_enroll;
    vdev->device.get_authenticator_id = fingerprint_get_auth_id;
    vdev->device.set_active_group = fingerprint_set_active_group;
    vdev->device.authenticate = fingerprint_authenticate;
    vdev->device.cancel = fingerprint_cancel;
    vdev->device.enumerate = fingerprint_enumerate;
    vdev->device.remove = fingerprint_remove;
    vdev->device.set_notify = set_notify_callback;
    vdev->device.notify = NULL;

    vdev->active_gid = 0;
    memset(&tz, 0, sizeof(trust_zone_t));
    tz.fd_crypt_mem = -1;
    tz.fd_ion = -1;
    tz.secfd_info.fd_ion_handle = -1;

    pthread_mutex_init(&vdev->lock, NULL);
    pthread_mutex_init(&sensor.lock, NULL);
    pthread_mutex_init(&tz.lock, NULL);
    pthread_mutex_init(&tz.timeout.lock, NULL);
    pthread_cond_init(&tz.timeout.cond, NULL);
    pthread_cond_init(&sensor.cond, NULL);
    sensor.signal = false;
    tz.timeout.timeout_thread = 0;

    *device = &vdev->device.common;

    memset(&sensor, 0, sizeof(vcs_sensor_t));
    sensor.fd = open(SENSOR_FILE_NAME, O_RDWR);
    if (sensor.fd < 0) {
        ALOGE("Open sensor error!");
        return -1;
    }
    sensor_init();
    sensor_register();
    sensor_uninit();

    pthread_mutex_lock(&vdev->lock);
    sensor_init();
    db_init(vdev);
    vcs_init();
    vcs_uninit();
    vcs_init();
    vcs_start_auth_session();
    vcs_uninit();
    sensor_uninit();
    pthread_mutex_unlock(&vdev->lock);

    return 0;
}

static struct hw_module_methods_t fingerprint_module_methods = {
    .open = fingerprint_open,
};

fingerprint_module_t HAL_MODULE_INFO_SYM = {
    .common = {
        .tag                = HARDWARE_MODULE_TAG,
        .module_api_version = FINGERPRINT_MODULE_API_VERSION_2_1,
        .hal_api_version    = HARDWARE_HAL_API_VERSION,
        .id                 = FINGERPRINT_HARDWARE_MODULE_ID,
        .name               = "K3GXX Fingerprint HAL",
        .author             = "ljzyal(ljzyal@gmail.com)",
        .methods            = &fingerprint_module_methods,
    },
};

