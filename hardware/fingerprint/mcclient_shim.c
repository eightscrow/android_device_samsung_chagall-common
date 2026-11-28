/*
 * SPDX-FileCopyrightText: 2026 eightscrow
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The source-built libMcClient is a system module. Resolve the entry points
 * from the vendor copy of libMcClient.so on first use.
 */

#define LOG_TAG "Fingerprint_mcclient"

#include <dlfcn.h>
#include <pthread.h>

#include <cutils/log.h>

#include "MobiCoreDriverApi.h"

static struct {
    mcResult_t (*open_device)(uint32_t);
    mcResult_t (*close_device)(uint32_t);
    mcResult_t (*open_session)(mcSessionHandle_t *, const mcUuid_t *, uint8_t *, uint32_t);
    mcResult_t (*close_session)(mcSessionHandle_t *);
    mcResult_t (*notify)(mcSessionHandle_t *);
    mcResult_t (*wait_notification)(mcSessionHandle_t *, int32_t);
    mcResult_t (*malloc_wsm)(uint32_t, uint32_t, uint32_t, uint8_t **, uint32_t);
    mcResult_t (*free_wsm)(uint32_t, uint8_t *);
    mcResult_t (*map)(mcSessionHandle_t *, void *, uint32_t, mcBulkMap_t *);
    mcResult_t (*unmap)(mcSessionHandle_t *, void *, mcBulkMap_t *);
} mc;

static pthread_once_t mc_once = PTHREAD_ONCE_INIT;
static int mc_loaded;

static void mc_load(void) {
    void *lib = dlopen("libMcClient.so", RTLD_NOW);
    if (lib == NULL) {
        ALOGE("Cannot load libMcClient.so: %s", dlerror());
        return;
    }
    mc.open_device = dlsym(lib, "mcOpenDevice");
    mc.close_device = dlsym(lib, "mcCloseDevice");
    mc.open_session = dlsym(lib, "mcOpenSession");
    mc.close_session = dlsym(lib, "mcCloseSession");
    mc.notify = dlsym(lib, "mcNotify");
    mc.wait_notification = dlsym(lib, "mcWaitNotification");
    mc.malloc_wsm = dlsym(lib, "mcMallocWsm");
    mc.free_wsm = dlsym(lib, "mcFreeWsm");
    mc.map = dlsym(lib, "mcMap");
    mc.unmap = dlsym(lib, "mcUnmap");
    mc_loaded = mc.open_device && mc.close_device && mc.open_session && mc.close_session &&
                mc.notify && mc.wait_notification && mc.malloc_wsm && mc.free_wsm &&
                mc.map && mc.unmap;
    if (!mc_loaded) {
        ALOGE("libMcClient.so lacks a MobiCore client function");
    }
}

static int mc_ready(void) {
    pthread_once(&mc_once, mc_load);
    return mc_loaded;
}

mcResult_t mcOpenDevice(uint32_t deviceId) {
    return mc_ready() ? mc.open_device(deviceId) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcCloseDevice(uint32_t deviceId) {
    return mc_ready() ? mc.close_device(deviceId) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcOpenSession(mcSessionHandle_t *session, const mcUuid_t *uuid,
                         uint8_t *tci, uint32_t tciLen) {
    return mc_ready() ? mc.open_session(session, uuid, tci, tciLen) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcCloseSession(mcSessionHandle_t *session) {
    return mc_ready() ? mc.close_session(session) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcNotify(mcSessionHandle_t *session) {
    return mc_ready() ? mc.notify(session) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcWaitNotification(mcSessionHandle_t *session, int32_t timeout) {
    return mc_ready() ? mc.wait_notification(session, timeout) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcMallocWsm(uint32_t deviceId, uint32_t align, uint32_t len, uint8_t **wsm,
                       uint32_t wsmFlags) {
    return mc_ready() ? mc.malloc_wsm(deviceId, align, len, wsm, wsmFlags) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcFreeWsm(uint32_t deviceId, uint8_t *wsm) {
    return mc_ready() ? mc.free_wsm(deviceId, wsm) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcMap(mcSessionHandle_t *session, void *buf, uint32_t len,
                 mcBulkMap_t *mapInfo) {
    return mc_ready() ? mc.map(session, buf, len, mapInfo) : MC_DRV_ERR_UNKNOWN;
}

mcResult_t mcUnmap(mcSessionHandle_t *session, void *buf, mcBulkMap_t *mapInfo) {
    return mc_ready() ? mc.unmap(session, buf, mapInfo) : MC_DRV_ERR_UNKNOWN;
}
