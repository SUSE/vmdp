/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright 2014-2026 SUSE LLC
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "pvvxsvc.h"
#include <stdio.h>
#include <Wbemidl.h>
#include <Psapi.h>

IWbemLocator *g_locator;
IWbemServices *g_server;

#pragma warning(default : 4201)

void co_cleanup(void)
{
    if (g_locator) {
        g_locator->Release();
        g_locator = NULL;
    }
    if (g_server) {
        g_server->Release();
        g_server = NULL;
    }
    CoUninitialize();
}

BOOL co_init(void)
{
    HRESULT status  = S_OK;
    BOOL initialized;

    status = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(status)) {
        printf("Cannot initialize COM");
        return FALSE;
    }
    initialized = TRUE;

    status = CoInitializeSecurity(NULL,
                                 -1,
                                 NULL,
                                 NULL,
                                 RPC_C_AUTHN_LEVEL_PKT,
                                 RPC_C_IMP_LEVEL_IMPERSONATE,
                                 NULL,
                                 EOAC_NONE,
                                 0);

    if (FAILED(status)) {
        printf("Cannot initialize security\n");
        return FALSE;
    }

    status = CoCreateInstance(CLSID_WbemLocator,
                              NULL,
                              CLSCTX_INPROC_SERVER,
                              IID_IWbemLocator,
                              (LPVOID *)&g_locator);
    if (FAILED(status)) {
        printf("Cannot create instance");
        return FALSE;
    }

    status = g_locator->ConnectServer((BSTR)L"root\\cimv2",
                                      NULL,
                                      NULL,
                                      0L,
                                      0L,
                                      NULL,
                                      NULL,
                                      &g_server);
    if (FAILED(status)) {
        printf("Cannot connect to wmi server");
        co_cleanup();
        return FALSE;
    }

    status = CoSetProxyBlanket(g_server,
                               RPC_C_AUTHN_WINNT,
                               RPC_C_AUTHZ_NONE,
                               NULL,
                               RPC_C_AUTHN_LEVEL_CALL,
                               RPC_C_IMP_LEVEL_IMPERSONATE,
                               NULL,
                               EOAC_NONE);
    if (FAILED(status)) {
        printf("Cannot set proxy blanket");
        co_cleanup();
        return FALSE;
    }
    return TRUE;
}

static void
mem_set_stat(virtio_bln_stat_t *mstat, uint16_t tag, uint64_t val)
{
    mstat[tag].tag = tag;
    mstat[tag].val = val;
}

/* The raw class holds running totals, which is what the host expects. */
static uint64_t
mem_get_counter(IWbemClassObject *memory, LPCWSTR name, uint64_t unit)
{
    VARIANT var_val;
    uint64_t val = (uint64_t)-1;

    VariantInit(&var_val);
    if (SUCCEEDED(memory->Get(name, 0, &var_val, NULL, NULL))
            && var_val.vt == VT_I4) {
        val = (uint64_t)var_val.ulVal * unit;
    } else {
        printf("Cannot get %ls\n", name);
    }
    VariantClear(&var_val);
    return val;
}

BOOL
mem_update(virtio_bln_stat_t *mstat)
{
    PERFORMANCE_INFORMATION pi = {sizeof(pi)};
    IEnumWbemClassObject *enumerator = NULL;
    IWbemClassObject *memory = NULL;
    ULONG retcnt = 0;
    HRESULT status;
    uint16_t i;

    for (i = 0; i < VIRTIO_BALLOON_S_NR; i++) {
        mem_set_stat(mstat, i, (uint64_t)-1);
    }

    if (GetPerformanceInfo(&pi, sizeof(pi))) {
        /*
         * Available memory includes the standby cache, which Windows gives
         * back on demand.  Hosts compute the memory in use as total - free.
         */
        mem_set_stat(mstat, VIRTIO_BALLOON_S_MEMFREE,
            (uint64_t)pi.PhysicalAvailable * pi.PageSize);
        mem_set_stat(mstat, VIRTIO_BALLOON_S_AVAIL,
            (uint64_t)pi.PhysicalAvailable * pi.PageSize);
        mem_set_stat(mstat, VIRTIO_BALLOON_S_MEMTOT,
            (uint64_t)pi.PhysicalTotal * pi.PageSize);
        mem_set_stat(mstat, VIRTIO_BALLOON_S_CACHES,
            (uint64_t)pi.SystemCache * pi.PageSize);
    }

    status = g_server->ExecQuery(
        (BSTR)L"WQL",
        (BSTR)L"SELECT * FROM Win32_PerfRawData_PerfOS_Memory",
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        NULL,
        &enumerator);
    if (FAILED(status)) {
        printf("Cannot execute query\n");
        return FALSE;
    }

    enumerator->Next(WBEM_INFINITE, 1L, &memory, &retcnt);
    if (retcnt) {
        mem_set_stat(mstat, VIRTIO_BALLOON_S_SWAP_IN,
            mem_get_counter(memory, L"PagesInputPerSec", pi.PageSize));
        mem_set_stat(mstat, VIRTIO_BALLOON_S_SWAP_OUT,
            mem_get_counter(memory, L"PagesOutputPerSec", pi.PageSize));
        mem_set_stat(mstat, VIRTIO_BALLOON_S_MAJFLT,
            mem_get_counter(memory, L"PageReadsPerSec", 1));
        mem_set_stat(mstat, VIRTIO_BALLOON_S_MINFLT,
            mem_get_counter(memory, L"PageFaultsPerSec", 1));
        memory->Release();
    }
    enumerator->Release();
    return TRUE;
}
