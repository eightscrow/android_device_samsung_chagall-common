#
# Copyright (C) 2016 The Mokee Project
# Copyright (C) 2016 The CyanogenMod Project
# Modified for chagalllte.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)

LOCAL_MODULE := fingerprint.universal5420
LOCAL_MODULE_RELATIVE_PATH := hw
LOCAL_VENDOR_MODULE := true
LOCAL_SRC_FILES := \
    fingerprint.c \
    fingerprint_tz.c \
    hash.c \
    mcclient_shim.c

LOCAL_C_INCLUDES += \
    external/sqlite/dist \
    hardware/samsung_slsi/exynos5420/mobicore/common/MobiCore/inc \
    hardware/samsung_slsi/exynos5420/mobicore/daemon/ClientLib/public

LOCAL_HEADER_LIBRARIES := libhardware_headers

LOCAL_SHARED_LIBRARIES := \
        liblog \
        libsqlite \
        libdl \
        libion \
        libcutils

LOCAL_LDFLAGS += -Wl,--version-script,$(LOCAL_PATH)/exports.map
LOCAL_ADDITIONAL_DEPENDENCIES := $(LOCAL_PATH)/exports.map

LOCAL_MODULE_TAGS := optional

include $(BUILD_SHARED_LIBRARY)
